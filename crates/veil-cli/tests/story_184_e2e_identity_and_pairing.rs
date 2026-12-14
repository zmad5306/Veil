//! ADR-005 Story 3 (GitHub Issue #184) — Opaque-Box E2E CLI Identity, Stores & Pairing Suite
//! (F18 Ephemeral Root Keystore, F19 `IdentityPinStore`, F20 `WorkspaceStateStore` v2, F22 CLI Commands).
//!
//! 100% self-contained integration & adversarial MITM suite exercising the real in-process
//! `veil-server` (`require_device_pop: true`), real blind storage (`NextcloudSyncBackend`),
//! an in-process Axum `CompromisedServerProxy` with atomic mutation counters, disk permission /
//! `O_NOFOLLOW` symlink traps, v1 -> v2 state migration, offline Recovery Key recovery,
//! admin break-glass `root/reset`, rolling upgrade + Phase 3 global lockout, and
//! `EnvelopeScope::IdentityRoot` transfer.
//!
//! Tier map (49 tests):
//! - Tier 1 (`t1_*`): 20 happy-path tests (5 F18 + 5 F19 + 5 F20 + 5 F22)
//! - Tier 2 (`t2_*`): 20 adversarial/boundary tests (5 F18 + 5 F19 + 5 F20 + 5 F22)
//! - Tier 3 (`t3_*`): 5 pairwise integration tests (`T3-06`, `T3-20`, `T3-21`, `T3-25`, `T3-26`)
//! - Tier 4 (`t4_*`): 4 real-world CLI workloads (`T4-03`, `T4-04`, `T4-06`, `T4-13`)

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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use clap::Parser as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, CliError, DeviceRosterStatementDto, DeviceRosterStatementInputDto,
    ERR_DEVICE_PAIRING_SAS_MISMATCH, ERR_DEVICE_ROSTER_EQUIVOCATION, ERR_DEVICE_ROSTER_ROLLBACK,
    ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH, ERR_SIGNED_AUTHORITY_REQUIRED,
    ERR_WKEK_COMMITMENT_INVALID, ERR_WORKSPACE_AUTHORITY_INVALID, EncryptedAccountRootKeystore,
    EncryptedDeviceKeystore, IdentityPinStore, IdentityTrustLevel, ROOT_KEYSTORE_FORMAT_VERSION,
    ROOT_KEYSTORE_SALT_LEN, ScriptedSecretInput, SecretText, SessionStore, VeilApiClient,
    WORKSPACE_MANIFEST_RESOURCE_ID, WORKSPACE_STATE_VERSION_V1, WORKSPACE_STATE_VERSION_V2,
    WorkspaceStateStore, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, CryptoError, DeviceRosterEntry, Ed25519SigningKey, EnvelopeScope, FileKeyEnvelope,
    HybridClientKeyPair, KEY_ENVELOPE_VERSION, KdfParams, KeyWrapAlgorithm, MemoryLockPolicy,
    PurgeRegistry, RosterDeviceStatus, RosterKemAlgorithm, SigningAlgorithm,
    UnsignedDeviceRosterStatement, UnsignedWorkspaceAuthorityStatement, WorkspaceAuthorityMember,
    WorkspaceAuthorityRole, WorkspaceKeyEnvelope, WrapOptions, decode_recovery_key_bech32m,
    derive_recovery_ed25519_key, encode_recovery_key_bech32m, hash_device_roster_statement,
    hash_workspace_authority_statement, sign_device_roster_statement,
    sign_workspace_authority_statement, unwrap_key_hybrid_with_policy,
    wrap_key_hybrid_with_options,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, SecretBytes32, ServerConfig,
    TestClock, build_router,
};

#[derive(Debug, Clone)]
struct CliRunOutput {
    stdout: String,
    stderr: String,
}

impl CliRunOutput {
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim()).unwrap_or_else(|err| {
            panic!(
                "expected valid JSON on stdout, got `{err}`.\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

type ResponseMutator = Arc<dyn Fn(&str, &str, Value) -> Value + Send + Sync>;

#[derive(Clone, Default)]
#[allow(clippy::struct_field_names)]
struct ProxyCounters {
    post_envelopes: Arc<AtomicUsize>,
    post_share: Arc<AtomicUsize>,
    post_roster: Arc<AtomicUsize>,
    post_authority: Arc<AtomicUsize>,
    post_root: Arc<AtomicUsize>,
}

impl ProxyCounters {
    fn reset(&self) {
        self.post_envelopes.store(0, Ordering::SeqCst);
        self.post_share.store(0, Ordering::SeqCst);
        self.post_roster.store(0, Ordering::SeqCst);
        self.post_authority.store(0, Ordering::SeqCst);
        self.post_root.store(0, Ordering::SeqCst);
    }

    fn envelopes(&self) -> usize {
        self.post_envelopes.load(Ordering::SeqCst)
    }

    fn share(&self) -> usize {
        self.post_share.load(Ordering::SeqCst)
    }

    fn roster(&self) -> usize {
        self.post_roster.load(Ordering::SeqCst)
    }

    fn authority(&self) -> usize {
        self.post_authority.load(Ordering::SeqCst)
    }

    fn root(&self) -> usize {
        self.post_root.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct MitmProxyState {
    upstream_base_url: String,
    http: reqwest::Client,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
}

async fn mitm_proxy_handler(
    State(state): State<MitmProxyState>,
    req: Request<Body>,
) -> Response<Body> {
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
    let path_only = req.uri().path().to_owned();

    if method == axum::http::Method::POST {
        if path_only.ends_with("/envelopes") {
            state.counters.post_envelopes.fetch_add(1, Ordering::SeqCst);
        } else if path_only.ends_with("/share") {
            state.counters.post_share.fetch_add(1, Ordering::SeqCst);
        } else if path_only == "/v1/identity/roster" {
            state.counters.post_roster.fetch_add(1, Ordering::SeqCst);
        } else if path_only.ends_with("/authority") {
            state.counters.post_authority.fetch_add(1, Ordering::SeqCst);
        } else if path_only == "/v1/identity/root" {
            state.counters.post_root.fetch_add(1, Ordering::SeqCst);
        }
    }

    let target_url = format!("{}{}", state.upstream_base_url, path_and_query);
    let mut outbound = state.http.request(
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
        &target_url,
    );
    for (name, val) in req.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host" || lower == "content-length" {
            continue;
        }
        outbound = outbound.header(name.as_str(), val.as_bytes());
    }
    let body_bytes = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    if !body_bytes.is_empty() {
        outbound = outbound.body(body_bytes.to_vec());
    }

    let upstream_resp = outbound.send().await.unwrap();
    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
    let content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut final_bytes = upstream_resp.bytes().await.unwrap().to_vec();

    let mutator_opt = state.mutator.lock().unwrap().clone();
    if let Some(mutator) = mutator_opt
        && status.is_success()
        && content_type.contains("application/json")
        && let Ok(parsed) = serde_json::from_slice::<Value>(&final_bytes)
    {
        let mutated = mutator(method.as_str(), &path_only, parsed);
        final_bytes = serde_json::to_vec(&mutated).unwrap();
    }

    let mut builder = Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header("content-type", content_type);
    }
    builder.body(Body::from(final_bytes)).unwrap()
}

fn assert_no_canary_leak(haystack: &str, canaries: &[&str]) {
    for c in canaries {
        if c.is_empty() {
            continue;
        }
        assert!(
            !haystack.contains(c),
            "forbidden secret canary `{c}` leaked in output:\n{haystack}"
        );
    }
}

fn assert_no_tmp_files(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".veil-tmp-")
                && !Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("part")),
            "unexpected leftover temp file `{name}` in {}",
            dir.display()
        );
    }
}

#[cfg(unix)]
fn assert_mode_0o600(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o600,
        "expected mode 0o600 on {}, got {mode:#o}",
        path.display()
    );
}

#[cfg(unix)]
fn assert_mode_0o700(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o700,
        "expected mode 0o700 on {}, got {mode:#o}",
        dir.display()
    );
}

fn assert_is_8x4_base32_sas(sas: &str) {
    let groups: Vec<&str> = sas.split('-').collect();
    assert_eq!(groups.len(), 8, "SAS must have 8 groups: {sas}");
    for g in groups {
        assert_eq!(g.len(), 4, "each SAS group must be 4 chars: {sas}");
        assert!(
            g.chars().all(|c| matches!(c, 'A'..='Z' | '2'..='7')),
            "SAS must use RFC 4648 Base32 alphabet: {sas}"
        );
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone)]
struct TestActor {
    username: String,
    user_id: String,
    device_id: String,
    config_dir: PathBuf,
    password: String,
    dev_passphrase: String,
    root_passphrase: String,
    totp_secret: String,
    root_pk_b64: Option<String>,
    root_fp: Option<String>,
    identity_sas: Option<String>,
    recovery_key_bech32m: Option<String>,
}

struct IdentityHarness {
    server_url: String,
    proxy_url: String,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    sync_root: TempDir,
    work_dir: TempDir,
    clock: Arc<TestClock>,
    fast_kdf: KdfParams,
}

impl IdentityHarness {
    async fn start() -> Self {
        Self::start_with_opts(false).await
    }

    async fn start_with_opts(require_signed_rosters: bool) -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "4d".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.totp_encryption_key = SecretBytes32::new([0x4d; 32]);
        cfg.using_dev_totp_key = false;
        cfg.admin_bootstrap_token = Some(veil_server::SecretString::new(
            "story-184-id-bootstrap-token-32b!!".to_owned(),
        ));
        cfg.access_token_ttl_secs = 3600;
        cfg.refresh_token_ttl_secs = 7200;
        cfg.step_up_ttl_secs = 600;
        cfg.capability_claim_ttl_secs = 120;
        cfg.totp_max_attempts = 20;
        cfg.totp_rate_limit_window_secs = 180;
        cfg.require_device_pop = true;
        cfg.require_pq_hybrid_kem = false;
        cfg.require_signed_rosters = require_signed_rosters;

        let state = AppState::with_stores(
            Arc::new(cfg),
            Arc::new(InMemoryIdentityStore::new()),
            Arc::new(InMemoryPolicyStore::new()),
            Arc::new(InMemoryKeyVaultStore::new()),
            Arc::new(InMemoryAuditStore::new()),
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let app = build_router(state);
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let server_url = format!("http://{addr}");

        let counters = ProxyCounters::default();
        let mutator: Arc<Mutex<Option<ResponseMutator>>> = Arc::new(Mutex::new(None));
        let proxy_state = MitmProxyState {
            upstream_base_url: server_url.clone(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            counters: counters.clone(),
            mutator: mutator.clone(),
        };
        let proxy_app = Router::new()
            .fallback(mitm_proxy_handler)
            .with_state(proxy_state);
        let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app).await;
        });

        Self {
            server_url,
            proxy_url: format!("http://{proxy_addr}"),
            counters,
            mutator,
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            clock,
            fast_kdf: KdfParams::new(1024, 1, 1).unwrap(),
        }
    }

    fn cli_clock(&self) -> CliClock {
        let c = Arc::clone(&self.clock);
        Arc::new(move || c.now())
    }

    fn set_mutator<F>(&self, f: F)
    where
        F: Fn(&str, &str, Value) -> Value + Send + Sync + 'static,
    {
        *self.mutator.lock().unwrap() = Some(Arc::new(f));
    }

    fn clear_mutator(&self) {
        *self.mutator.lock().unwrap() = None;
    }

    fn advance_totp(&self) {
        self.clock.advance_secs(31);
    }

    fn totp_code(&self, secret_base32: &str) -> String {
        let bytes = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(Algorithm::SHA1, 6, 1, 30, bytes, None, String::new());
        let ts = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(ts)
    }

    async fn run_cli_with_kdf(
        &self,
        kdf: KdfParams,
        config_dir: &Path,
        extra_args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CliRunOutput, CliError> {
        let mut argv = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            self.proxy_url.clone(),
            "--config-dir".to_owned(),
            config_dir.to_str().unwrap().to_owned(),
            "--storage-backend".to_owned(),
            "nextcloud-local".to_owned(),
            "--sync-root".to_owned(),
            self.sync_root.path().to_str().unwrap().to_owned(),
        ];
        argv.extend(extra_args.iter().map(|s| (*s).to_owned()));
        let cli = Cli::try_parse_from(argv).expect("CLI args must parse");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let res =
            run_cli_with_io_and_clock(cli, kdf, self.cli_clock(), input, &mut stdout, &mut stderr)
                .await;
        match res {
            Ok(()) => Ok(CliRunOutput {
                stdout: String::from_utf8(stdout).unwrap(),
                stderr: String::from_utf8(stderr).unwrap(),
            }),
            Err(err) => Err(err),
        }
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        extra_args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CliRunOutput, CliError> {
        self.run_cli_with_kdf(self.fast_kdf, config_dir, extra_args, input)
            .await
    }

    async fn create_actor(
        &self,
        username: &str,
        device_id: &str,
        init_identity: bool,
    ) -> TestActor {
        self.create_actor_with_kdf(username, device_id, init_identity, self.fast_kdf)
            .await
    }

    async fn create_actor_with_kdf(
        &self,
        username: &str,
        device_id: &str,
        init_identity: bool,
        init_kdf: KdfParams,
    ) -> TestActor {
        let config_dir = self
            .work_dir
            .path()
            .join(format!("cfg_{username}_{device_id}"));
        let password = format!("Pw-{username}-Strong!2026");
        let dev_passphrase = format!("DevPass-{username}-{device_id}-2026");
        let root_passphrase = format!("RootPass-{username}-Canary!2026");

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let reg_json = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
                    "register",
                    "--username",
                    username,
                    "--password-stdin",
                ],
                &mut reg_in,
            )
            .await
            .unwrap()
            .json();
        let user_id = reg_json["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let _ = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
                    "login",
                    "--username",
                    username,
                    "--password-stdin",
                ],
                &mut login_in,
            )
            .await
            .unwrap();

        let mut totp_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let totp_enr = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
                &mut totp_in,
            )
            .await
            .unwrap()
            .json();
        let totp_secret = totp_enr["secret_base32"].as_str().unwrap().to_owned();
        self.advance_totp();
        let confirm_code = self.totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([&confirm_code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await
            .unwrap();

        self.advance_totp();
        let enr_t = self.totp_code(&totp_secret);
        let mut enr_in = ScriptedSecretInput::from_stdin_lines([&dev_passphrase, &enr_t]);
        let _ = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
                    "device",
                    "enroll",
                    "--device-id",
                    device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut enr_in,
            )
            .await
            .unwrap();

        let (root_pk_b64, root_fp, identity_sas, recovery_key_bech32m) = if init_identity {
            self.advance_totp();
            let id_t = self.totp_code(&totp_secret);
            let mut id_in =
                ScriptedSecretInput::from_stdin_lines([&id_t, &dev_passphrase, &root_passphrase]);
            let init_json = self
                .run_cli_with_kdf(
                    init_kdf,
                    &config_dir,
                    &[
                        "--json",
                        "identity",
                        "init",
                        "--passphrase-stdin",
                        "--root-passphrase-stdin",
                        "--totp-stdin",
                    ],
                    &mut id_in,
                )
                .await
                .unwrap()
                .json();
            (
                Some(
                    init_json["root_public_key_b64"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                ),
                Some(
                    init_json["root_fingerprint_sha256"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                ),
                Some(init_json["identity_sas"].as_str().unwrap().to_owned()),
                Some(
                    init_json["recovery_key_bech32m"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                ),
            )
        } else {
            (None, None, None, None)
        };

        TestActor {
            username: username.to_owned(),
            user_id,
            device_id: device_id.to_owned(),
            config_dir,
            password,
            dev_passphrase,
            root_passphrase,
            totp_secret,
            root_pk_b64,
            root_fp,
            identity_sas,
            recovery_key_bech32m,
        }
    }

    async fn bootstrap_admin_actor(&self, username: &str, device_id: &str) -> TestActor {
        let http = reqwest::Client::new();
        let password = format!("Pw-{username}-Admin!2026");
        let resp = http
            .post(format!("{}/v1/admin/bootstrap", self.server_url))
            .header(BOOTSTRAP_TOKEN_HEADER, "story-184-id-bootstrap-token-32b!!")
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
        let body: Value = resp.json().await.unwrap();
        let user_id = body["user_id"].as_str().unwrap().to_owned();

        let config_dir = self
            .work_dir
            .path()
            .join(format!("cfg_{username}_{device_id}"));
        let dev_passphrase = format!("DevPass-{username}-{device_id}-2026");
        let root_passphrase = format!("RootPass-{username}-2026");

        let mut login_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let _ = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
                    "login",
                    "--username",
                    username,
                    "--password-stdin",
                ],
                &mut login_in,
            )
            .await
            .unwrap();

        let mut totp_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let totp_enr = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
                &mut totp_in,
            )
            .await
            .unwrap()
            .json();
        let totp_secret = totp_enr["secret_base32"].as_str().unwrap().to_owned();
        self.advance_totp();
        let confirm_code = self.totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([&confirm_code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await
            .unwrap();

        self.advance_totp();
        let enr_t = self.totp_code(&totp_secret);
        let mut enr_in = ScriptedSecretInput::from_stdin_lines([&dev_passphrase, &enr_t]);
        let _ = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
                    "device",
                    "enroll",
                    "--device-id",
                    device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut enr_in,
            )
            .await
            .unwrap();

        self.advance_totp();
        let id_t = self.totp_code(&totp_secret);
        let mut id_in =
            ScriptedSecretInput::from_stdin_lines([&id_t, &dev_passphrase, &root_passphrase]);
        let init_json = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
                    "identity",
                    "init",
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut id_in,
            )
            .await
            .unwrap()
            .json();

        TestActor {
            username: username.to_owned(),
            user_id,
            device_id: device_id.to_owned(),
            config_dir,
            password,
            dev_passphrase,
            root_passphrase,
            totp_secret,
            root_pk_b64: Some(
                init_json["root_public_key_b64"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            ),
            root_fp: Some(
                init_json["root_fingerprint_sha256"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            ),
            identity_sas: Some(init_json["identity_sas"].as_str().unwrap().to_owned()),
            recovery_key_bech32m: Some(
                init_json["recovery_key_bech32m"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            ),
        }
    }

    async fn create_signed_workspace(&self, owner: &TestActor, name: &str) -> String {
        self.advance_totp();
        let t = self.totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            &t,
            &owner.dev_passphrase,
            &owner.root_passphrase,
        ]);
        let out = self
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap()
            .json();
        out["workspace_id"].as_str().unwrap().to_owned()
    }

    async fn create_legacy_workspace(&self, owner: &TestActor, name: &str) -> String {
        self.advance_totp();
        let t = self.totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([&t, &owner.dev_passphrase]);
        let out = self
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap()
            .json();
        out["workspace_id"].as_str().unwrap().to_owned()
    }

    async fn add_member(&self, owner: &TestActor, ws_id: &str, member: &TestActor, role: &str) {
        self.advance_totp();
        let t = self.totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            &owner.dev_passphrase,
            &t,
            &owner.root_passphrase,
        ]);
        let mut args = vec![
            "--json",
            "workspace",
            "add-member",
            "--workspace-id",
            ws_id,
            "--user-id",
            &member.user_id,
            "--role",
            role,
            "--passphrase-stdin",
            "--root-passphrase-stdin",
            "--totp-stdin",
        ];
        if let Some(ref rpk) = member.root_pk_b64 {
            args.push("--member-root-pk");
            args.push(rpk.as_str());
        }
        let _ = self
            .run_cli(&owner.config_dir, &args, &mut inp)
            .await
            .unwrap();
    }

    async fn pair_init_second_device(
        &self,
        actor: &TestActor,
        new_device_id: &str,
        new_dev_pass: &str,
    ) -> (PathBuf, Value) {
        let dev2_cfg = self
            .work_dir
            .path()
            .join(format!("cfg_{}_{new_device_id}", actor.username));
        self.advance_totp();
        let lt = self.totp_code(&actor.totp_secret);
        let mut lin = ScriptedSecretInput::from_stdin_lines([&actor.password, &lt]);
        let _ = self
            .run_cli(
                &dev2_cfg,
                &[
                    "--json",
                    "login",
                    "--username",
                    &actor.username,
                    "--password-stdin",
                    "--totp-stdin",
                ],
                &mut lin,
            )
            .await
            .unwrap();

        self.advance_totp();
        let pt = self.totp_code(&actor.totp_secret);
        let mut pin = ScriptedSecretInput::from_stdin_lines([new_dev_pass, &pt]);
        let pair_json = self
            .run_cli(
                &dev2_cfg,
                &[
                    "--json",
                    "device",
                    "pair-init",
                    "--device-id",
                    new_device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut pin,
            )
            .await
            .unwrap()
            .json();
        (dev2_cfg, pair_json)
    }

    async fn pair_and_approve_second_device(
        &self,
        actor: &TestActor,
        new_device_id: &str,
        new_dev_pass: &str,
    ) -> (PathBuf, Value) {
        let (dev2_cfg, pair_json) = self
            .pair_init_second_device(actor, new_device_id, new_dev_pass)
            .await;
        let sas = pair_json["pairing_sas"].as_str().unwrap().to_owned();
        self.advance_totp();
        let at = self.totp_code(&actor.totp_secret);
        let mut ain = ScriptedSecretInput::from_stdin_lines([
            &at,
            &actor.dev_passphrase,
            &actor.root_passphrase,
        ]);
        let app_json = self
            .run_cli(
                &actor.config_dir,
                &[
                    "--json",
                    "device",
                    "pair-approve",
                    "--device-id",
                    new_device_id,
                    "--sas",
                    &sas,
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut ain,
            )
            .await
            .unwrap()
            .json();
        (dev2_cfg, app_json)
    }

    async fn status_ws(&self, actor: &TestActor, ws_id: &str) -> Result<CliRunOutput, CliError> {
        self.advance_totp();
        let t = self.totp_code(&actor.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([&actor.dev_passphrase, &t]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }

    async fn encrypt_doc(
        &self,
        actor: &TestActor,
        ws_id: &str,
        filename: &str,
        contents: &[u8],
    ) -> Result<CliRunOutput, CliError> {
        let src = self.work_dir.path().join(filename);
        fs::write(&src, contents).unwrap();
        let vpath = format!("/{filename}");
        self.advance_totp();
        let t = self.totp_code(&actor.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([&actor.dev_passphrase, &t]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                ws_id,
                "--input",
                src.to_str().unwrap(),
                "--virtual-path",
                &vpath,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }
}

// ============================================================================
// TIER 1 — HAPPY PATH (20 tests: 5 F18 + 5 F19 + 5 F20 + 5 F22)
// ============================================================================

#[tokio::test]
async fn t1_f18_root_keystore_created_atomically_with_0o600_and_argon2id_metadata() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f18_1", "dev_a18_1", true).await;

    let store = SessionStore::new(alice.config_dir.clone());
    let uid = UserId::new(&alice.user_id).unwrap();
    let ks_path = store.root_keystore_path(&uid);
    let ids_dir = ks_path.parent().unwrap();
    assert!(ks_path.is_file());
    assert_no_tmp_files(ids_dir);

    #[cfg(unix)]
    {
        assert_mode_0o700(ids_dir);
        assert_mode_0o600(&ks_path);
    }

    let raw: Value = serde_json::from_str(&fs::read_to_string(&ks_path).unwrap()).unwrap();
    assert_eq!(raw["format_version"], json!(ROOT_KEYSTORE_FORMAT_VERSION));
    assert_eq!(raw["user_id"], json!(alice.user_id));
    assert_eq!(raw["signature_algorithm"], json!("ed25519"));
    assert_eq!(raw["kdf"]["algorithm"], json!("argon2id"));
    let salt_bytes = BASE64_STANDARD
        .decode(raw["kdf"]["salt_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(salt_bytes.len(), ROOT_KEYSTORE_SALT_LEN);
    assert_eq!(raw["cipher_suite"], json!("Aes256Gcm"));
    assert_ne!(raw["encrypted_private_key_b64"].as_str().unwrap(), "");
    assert_eq!(
        raw["root_public_key_b64"].as_str().unwrap(),
        alice.root_pk_b64.as_deref().unwrap()
    );
}

#[tokio::test]
async fn t1_f18_root_keystore_production_argon2id_params_enforced_64mib_time3_p1() {
    let h = IdentityHarness::start().await;
    let alice = h
        .create_actor_with_kdf(
            "alice_f18_prod",
            "dev_a18_prod",
            true,
            KdfParams::owasp_recommended(),
        )
        .await;

    let store = SessionStore::new(alice.config_dir.clone());
    let ks_path = store.root_keystore_path(&UserId::new(&alice.user_id).unwrap());
    let raw: Value = serde_json::from_str(&fs::read_to_string(&ks_path).unwrap()).unwrap();
    assert_eq!(raw["kdf"]["memory_cost_kib"], json!(65_536));
    assert_eq!(raw["kdf"]["time_cost"], json!(3));
    assert_eq!(raw["kdf"]["parallelism"], json!(1));

    // Unlocking & signing with production Argon2id parameters succeeds cleanly
    let ks = EncryptedAccountRootKeystore::load(&ks_path).unwrap();
    let reg = PurgeRegistry::new();
    let derived_pk_b64 = ks
        .with_unlocked_signing_key(
            &SecretText::new(&alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |rsk| Ok(BASE64_STANDARD.encode(rsk.verifying_key()?.as_bytes())),
        )
        .unwrap();
    assert_eq!(derived_pk_b64, alice.root_pk_b64.unwrap());
}

#[tokio::test]
async fn t1_f18_root_keystore_unlock_derives_exact_rpk_and_signs_roster() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f18_3", "dev_a18_3a", true).await;
    let store = SessionStore::new(alice.config_dir.clone());
    let ks_path = store.root_keystore_path(&UserId::new(&alice.user_id).unwrap());
    let bytes_before = fs::read(&ks_path).unwrap();

    let (_dev2_cfg, approve_json) = h
        .pair_and_approve_second_device(&alice, "dev_a18_3b", "DevPass-3b!")
        .await;
    assert_eq!(approve_json["roster_seq"], json!(2));

    // Keystore file bytes on disk remain untouched
    assert_eq!(fs::read(&ks_path).unwrap(), bytes_before);

    // Server DeviceRosterStatement[1, 2] carries the exact bit-for-bit RPK
    let mut no_in = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let show = h
        .run_cli(
            &alice.config_dir,
            &["--json", "identity", "show"],
            &mut no_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(show["roster_seq"], json!(2));
    assert_eq!(
        show["root_public_key_b64"].as_str().unwrap(),
        alice.root_pk_b64.as_deref().unwrap()
    );
}

#[tokio::test]
async fn t1_f18_root_keystore_aad_binds_user_id_alg_and_rpk_on_roundtrip() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f18_4", "dev_a18_4", true).await;
    let store = SessionStore::new(alice.config_dir.clone());
    let ks = EncryptedAccountRootKeystore::load(
        &store.root_keystore_path(&UserId::new(&alice.user_id).unwrap()),
    )
    .unwrap();
    assert_eq!(ks.user_id, alice.user_id);
    assert_eq!(ks.signature_algorithm, "ed25519");
    assert_eq!(ks.root_public_key_b64, alice.root_pk_b64.clone().unwrap());
    assert_eq!(
        ks.identity_sas().unwrap(),
        alice.identity_sas.clone().unwrap()
    );

    let mut no_in = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let show = h
        .run_cli(
            &alice.config_dir,
            &["--json", "identity", "show"],
            &mut no_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(show["user_id"], json!(ks.user_id));
    assert_eq!(show["root_public_key_b64"], json!(ks.root_public_key_b64));
    assert_eq!(show["identity_sas"], json!(ks.identity_sas().unwrap()));
}

#[tokio::test]
async fn t1_f18_root_keystore_zero_secret_leak_in_stdout_stderr_and_json_on_init_and_use() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f18_5", "dev_a18_5", false).await;
    let canary_root = "CANARY-ROOT-PASSPHRASE-ZERO-LEAK-777!";

    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut id_in = ScriptedSecretInput::from_stdin_lines([&t, &alice.dev_passphrase, canary_root]);
    let init_out = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "init",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut id_in,
        )
        .await
        .unwrap();
    assert_no_canary_leak(&init_out.stdout, &[canary_root, &alice.dev_passphrase]);
    assert_no_canary_leak(&init_out.stderr, &[canary_root, &alice.dev_passphrase]);

    let rec_key = init_out.json()["recovery_key_bech32m"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(rec_key.starts_with("veilrec1"));
    assert_no_canary_leak(&init_out.stderr, &[&rec_key]);

    // On-disk root keystore contains neither passphrase nor recovery key
    let store = SessionStore::new(alice.config_dir.clone());
    let ks_raw =
        fs::read_to_string(store.root_keystore_path(&UserId::new(&alice.user_id).unwrap()))
            .unwrap();
    assert_no_canary_leak(&ks_raw, &[canary_root, &rec_key, &alice.dev_passphrase]);

    // Subsequent `identity show` & `workspace create` never leak root passphrase or recovery key
    let mut no_in = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let show_out = h
        .run_cli(
            &alice.config_dir,
            &["--json", "identity", "show"],
            &mut no_in,
        )
        .await
        .unwrap();
    assert_no_canary_leak(&show_out.stdout, &[canary_root, &rec_key]);
    assert_no_canary_leak(&show_out.stderr, &[canary_root, &rec_key]);

    h.advance_totp();
    let ws_t = h.totp_code(&alice.totp_secret);
    let mut ws_in =
        ScriptedSecretInput::from_stdin_lines([&ws_t, &alice.dev_passphrase, canary_root]);
    let ws_out = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "ZeroLeak WS",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ws_in,
        )
        .await
        .unwrap();
    assert_no_canary_leak(&ws_out.stdout, &[canary_root, &rec_key]);
    assert_no_canary_leak(&ws_out.stderr, &[canary_root, &rec_key]);
}

#[tokio::test]
async fn t1_f19_identity_pin_store_created_atomically_0o600_schema_v1_per_server_and_user() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f19_1", "dev_a19_1", true).await;

    let store = SessionStore::new(alice.config_dir.clone());
    let pin_store = IdentityPinStore::from_session_store(&store);
    let pin_path = pin_store.path();
    assert!(pin_path.is_file());
    assert_no_tmp_files(&alice.config_dir);

    #[cfg(unix)]
    assert_mode_0o600(pin_path);

    let raw: Value = serde_json::from_str(&fs::read_to_string(pin_path).unwrap()).unwrap();
    assert_eq!(raw["schema_version"], json!(1));
    let expected_key = format!("{}|{}", h.proxy_url.trim_end_matches('/'), alice.user_id);
    let pin = &raw["pins"][&expected_key];
    assert_eq!(pin["root_generation"], json!(1));
    assert_eq!(pin["root_signing_alg"], json!("ed25519"));
    assert_eq!(
        pin["root_public_key_b64"].as_str().unwrap(),
        alice.root_pk_b64.as_deref().unwrap()
    );
    assert_eq!(pin["last_verified_roster_seq"], json!(1));
    assert!(pin["last_verified_roster_hash_hex"].as_str().is_some());
    assert!(pin["device_kem_floors"].is_object());
    assert!(pin["trust_level"].is_string());
}

#[tokio::test]
async fn t1_f19_workspace_authority_pinned_rpk_takes_precedence_over_blind_tofu() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f19_2", "dev_a19_2", true).await;
    let bob = h.create_actor("bob_f19_2", "dev_b19_2", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Auth Precedence").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // Bob has no prior pin for Alice; running workspace status verifies authority and pins Alice as WorkspaceAuthority!
    let _ = h.status_ws(&bob, &ws_id).await.unwrap();
    let bob_pins = IdentityPinStore::from_session_store(&SessionStore::new(bob.config_dir.clone()));
    let pin = bob_pins
        .get_pin(&h.proxy_url, &UserId::new(&alice.user_id).unwrap())
        .unwrap()
        .expect("Alice must be pinned in Bob's IdentityPinStore");
    assert_eq!(pin.trust_level, IdentityTrustLevel::WorkspaceAuthority);
    assert_eq!(pin.root_public_key_b64, alice.root_pk_b64.unwrap());
}

#[tokio::test]
async fn t1_f19_explicit_identity_pin_command_upgrades_trust_level_to_explicit_verified() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f19_3", "dev_a19_3", true).await;
    let bob = h.create_actor("bob_f19_3", "dev_b19_3", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Explicit Pin WS").await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;
    let _ = h.status_ws(&bob, &ws_id).await.unwrap();

    // Upgrade Bob's WorkspaceAuthority pin for Alice to explicit_verified
    h.advance_totp();
    let t = h.totp_code(&bob.totp_secret);
    let mut inp = ScriptedSecretInput::from_stdin_lines([&t, &bob.dev_passphrase]);
    let pin_json = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "identity",
                "pin",
                "--user-id",
                &alice.user_id,
                "--workspace-id",
                &ws_id,
                "--root-fingerprint",
                alice.root_fp.as_deref().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(pin_json["trust_level"], json!("explicit_verified"));

    let bob_pins = IdentityPinStore::from_session_store(&SessionStore::new(bob.config_dir.clone()));
    let stored = bob_pins
        .get_pin(&h.proxy_url, &UserId::new(&alice.user_id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(stored.trust_level, IdentityTrustLevel::ExplicitVerified);

    // Subsequent status succeeds cleanly
    let _ = h.status_ws(&bob, &ws_id).await.unwrap();
}

#[tokio::test]
async fn t1_f19_monotonic_roster_seq_and_kem_floor_upgrade_advances_pin_cleanly() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f19_4", "dev_a19_4", true).await;
    let bob = h.create_actor("bob_f19_4", "dev_b19_4_1", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Monotonic Pin WS").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // Bob pairs 2nd PQ device (roster_seq 1 -> 2)
    let (_b2_cfg, _app) = h
        .pair_and_approve_second_device(&bob, "dev_b19_4_2", "DevPass-B2!")
        .await;

    // Alice runs workspace add-device --user-id <bob> -> Alice's pin advances to seq=2 with PQ floor
    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut inp = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                "dev_b19_4_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap();

    let alice_pins =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let bob_pin = alice_pins
        .get_pin(&h.proxy_url, &UserId::new(&bob.user_id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(bob_pin.last_verified_roster_seq, 2);
    assert!(bob_pin.last_verified_roster_hash_hex.is_some());
    assert_eq!(
        bob_pin
            .device_kem_floors
            .get("dev_b19_4_2")
            .map(String::as_str),
        Some("x25519-mlkem768")
    );
}

#[test]
fn t1_f19_server_url_normalization_isolates_pins_across_servers() {
    let dir = tempfile::tempdir().unwrap();
    let pin_store = IdentityPinStore::new(dir.path().join("identity_pins.json"));
    let uid = UserId::new("usr_norm_1").unwrap();
    let now = Utc::now();

    let k1 = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let pk1 = k1.verifying_key().unwrap();
    let fp1 = sha256_hex(pk1.as_bytes());

    let k2 = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let pk2 = k2.verifying_key().unwrap();
    let fp2 = sha256_hex(pk2.as_bytes());

    let _ = pin_store
        .pin_explicit(
            "http://127.0.0.1:9001/",
            &uid,
            1,
            SigningAlgorithm::Ed25519,
            &pk1,
            &fp1,
            now,
        )
        .unwrap();
    let _ = pin_store
        .pin_explicit(
            "http://127.0.0.1:9002",
            &uid,
            1,
            SigningAlgorithm::Ed25519,
            &pk2,
            &fp2,
            now,
        )
        .unwrap();

    // Trailing slash normalizes to the same server key
    let p1_no_slash = pin_store
        .get_pin("http://127.0.0.1:9001", &uid)
        .unwrap()
        .unwrap();
    assert_eq!(
        p1_no_slash.root_public_key_b64,
        BASE64_STANDARD.encode(pk1.as_bytes())
    );

    // Different port isolates into a distinct pin
    let p2 = pin_store
        .get_pin("http://127.0.0.1:9002/", &uid)
        .unwrap()
        .unwrap();
    assert_eq!(
        p2.root_public_key_b64,
        BASE64_STANDARD.encode(pk2.as_bytes())
    );
    assert_ne!(p1_no_slash.root_public_key_b64, p2.root_public_key_b64);
}

#[tokio::test]
async fn t1_f20_new_workspace_create_persists_schema_v2_with_all_authority_and_wkek_pins() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f20_1", "dev_a20_1", true).await;
    let ws_id = h.create_signed_workspace(&alice, "V2 Pins WS").await;

    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let path = ws_store.state_path(&ws_core);
    assert!(path.is_file());
    #[cfg(unix)]
    assert_mode_0o600(&path);

    let v2 = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    assert_eq!(v2.version, WORKSPACE_STATE_VERSION_V2);
    assert!(v2.security_pin.authority_genesis_hash_hex.is_some());
    assert_eq!(v2.security_pin.genesis_wk_version, Some(1));
    assert_eq!(v2.security_pin.last_authority_seq, Some(1));
    assert!(v2.security_pin.last_authority_statement_hash_hex.is_some());
    assert!(v2.security_pin.genesis_commitment_hash_hex.is_some());
    assert_eq!(v2.security_pin.highest_wk_version, Some(1));
    assert!(v2.security_pin.last_wkek_commitment_hash_hex.is_some());
    assert_eq!(v2.security_pin.last_wkek_authority_seq, Some(1));
}

#[tokio::test]
async fn t1_f20_v1_workspace_state_file_migrates_seamlessly_to_v2_preserving_v1_fields() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f20_2", "dev_a20_2", true).await;
    let ws_id = h.create_signed_workspace(&alice, "V1 Migration WS").await;
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let existing = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    let orig_mounted_at = existing.mounted_at;

    // Overwrite on-disk workspace state with exact v1 schema JSON
    let v1_json = json!({
        "version": WORKSPACE_STATE_VERSION_V1,
        "workspace_id": ws_id,
        "manifest_resource_id": existing.manifest_resource_id,
        "manifest_blob_id": existing.manifest_blob_id,
        "mounted_at": orig_mounted_at,
        "pending_wkek_envelopes": []
    });
    fs::write(
        ws_store.state_path(&ws_core),
        serde_json::to_vec_pretty(&v1_json).unwrap(),
    )
    .unwrap();

    // `veil workspace status` seamlessly loads v1, verifies server chains, and upgrades disk file to v2
    let st = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st["authority_seq"], json!(1));
    assert_eq!(st["wkek_commitment_verified"], json!(true));

    let migrated = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    assert_eq!(migrated.version, WORKSPACE_STATE_VERSION_V2);
    assert_eq!(migrated.manifest_resource_id, existing.manifest_resource_id);
    assert_eq!(migrated.mounted_at, orig_mounted_at);
    assert_eq!(migrated.security_pin.last_authority_seq, Some(1));
    assert_eq!(migrated.security_pin.highest_wk_version, Some(1));
}

#[tokio::test]
async fn t1_f20_authority_and_wkek_rotation_advances_v2_pins_monotonically() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f20_3", "dev_a20_3", true).await;
    let bob = h.create_actor("bob_f20_3", "dev_b20_3", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Monotonic V2 WS").await;
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));

    let before = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    h.advance_totp();
    let rt = h.totp_code(&alice.totp_secret);
    let mut rin = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &rt]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rin,
        )
        .await
        .unwrap();

    let after = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    assert_eq!(after.security_pin.last_authority_seq, Some(2));
    assert_eq!(after.security_pin.highest_wk_version, Some(2));
    assert_eq!(after.security_pin.last_wkek_authority_seq, Some(2));
    // Genesis pins stay bit-for-bit identical!
    assert_eq!(
        after.security_pin.authority_genesis_hash_hex,
        before.security_pin.authority_genesis_hash_hex
    );
    assert_eq!(after.security_pin.genesis_wk_version, Some(1));
    assert_eq!(
        after.security_pin.genesis_commitment_hash_hex,
        before.security_pin.genesis_commitment_hash_hex
    );
}

#[tokio::test]
async fn t1_f20_workspace_state_v2_persists_zero_secrets_or_plaintext_names() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f20_4", "dev_a20_4", true).await;
    let secret_ws_name = "SUPER_SECRET_PROJECT_ORION_DISPLAY_NAME";
    let secret_doc_name = "top_secret_roadmap_q4.txt";
    let ws_id = h.create_signed_workspace(&alice, secret_ws_name).await;
    let _ = h
        .encrypt_doc(&alice, &ws_id, secret_doc_name, b"classified body")
        .await
        .unwrap();

    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let raw = fs::read_to_string(ws_store.state_path(&WorkspaceId::new(&ws_id).unwrap())).unwrap();
    assert_no_canary_leak(
        &raw,
        &[
            secret_ws_name,
            secret_doc_name,
            &alice.password,
            &alice.dev_passphrase,
            &alice.root_passphrase,
            alice.recovery_key_bech32m.as_deref().unwrap(),
        ],
    );
}

#[tokio::test]
async fn t1_f20_workspace_state_v2_reloaded_across_fresh_cli_process_invocations() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f20_5", "dev_a20_5", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Fresh Reload WS").await;

    // Independent fresh CLI invocations reload v2 pins from disk and maintain continuity
    let st1 = h.status_ws(&alice, &ws_id).await.unwrap().json();
    let enc = h
        .encrypt_doc(&alice, &ws_id, "reload_doc.txt", b"reloaded ok")
        .await
        .unwrap()
        .json();
    let st2 = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st1["authority_seq"], json!(1));
    assert_eq!(enc["wk_version"], json!(1));
    assert_eq!(st2["wkek_commitment_verified"], json!(true));
}

#[tokio::test]
async fn t1_f22_cli_identity_init_and_show_text_and_json_contracts() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f22_1", "dev_a22_1", false).await;

    // Text mode `identity init` prints 8x4 SAS and one-time veilrec1... Recovery Key
    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut init_in =
        ScriptedSecretInput::from_stdin_lines([&t, &alice.dev_passphrase, &alice.root_passphrase]);
    let init_txt = h
        .run_cli(
            &alice.config_dir,
            &[
                "identity",
                "init",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut init_in,
        )
        .await
        .unwrap();
    assert!(init_txt.stdout.contains("veilrec1"));

    // JSON `identity show` matches exact generation/seq/fingerprint/SAS and NEVER includes recovery_key_bech32m
    let mut no_in = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let show_json = h
        .run_cli(
            &alice.config_dir,
            &["--json", "identity", "show"],
            &mut no_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(show_json["root_generation"], json!(1));
    assert_eq!(show_json["roster_seq"], json!(1));
    assert_is_8x4_base32_sas(show_json["identity_sas"].as_str().unwrap());
    assert_eq!(show_json["local_root_keystore_present"], json!(true));
    assert!(show_json.get("recovery_key_bech32m").is_none());

    // Text `identity show` also never re-prints veilrec1
    let mut no_in2 = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let show_txt = h
        .run_cli(&alice.config_dir, &["identity", "show"], &mut no_in2)
        .await
        .unwrap();
    assert!(!show_txt.stdout.contains("veilrec1"));
    assert!(
        show_txt
            .stdout
            .contains(show_json["identity_sas"].as_str().unwrap())
    );
}

#[tokio::test]
async fn t1_f22_cli_identity_pin_explicit_fingerprint_verifies_collaborator() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f22_2", "dev_a22_2", true).await;
    let bob = h.create_actor("bob_f22_2", "dev_b22_2", true).await;

    // 1. Offline pin in text mode
    let mut no_in = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let txt = h
        .run_cli(
            &alice.config_dir,
            &[
                "identity",
                "pin",
                "--user-id",
                &bob.user_id,
                "--root-fingerprint",
                bob.root_fp.as_deref().unwrap(),
                "--root-public-key-b64",
                bob.root_pk_b64.as_deref().unwrap(),
            ],
            &mut no_in,
        )
        .await
        .unwrap();
    assert!(txt.stdout.contains(bob.identity_sas.as_deref().unwrap()));

    // 2. Online pin via --workspace-id in JSON mode
    let ws_id = h.create_signed_workspace(&alice, "Pin Online WS").await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;
    h.advance_totp();
    let t = h.totp_code(&bob.totp_secret);
    let mut pin_in = ScriptedSecretInput::from_stdin_lines([&t, &bob.dev_passphrase]);
    let json_out = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "identity",
                "pin",
                "--user-id",
                &alice.user_id,
                "--workspace-id",
                &ws_id,
                "--root-fingerprint",
                alice.root_fp.as_deref().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut pin_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(json_out["trust_level"], json!("explicit_verified"));
    assert_eq!(
        json_out["identity_sas"].as_str().unwrap(),
        alice.identity_sas.as_deref().unwrap()
    );
}

#[tokio::test]
async fn t1_f22_cli_device_pair_init_and_pair_approve_activates_device_b() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f22_3", "dev_a22_3a", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Pair Approve WS").await;

    let dev_b_pass = "DevPass-PairB-22!";
    let (dev_b_cfg, pair_json) = h
        .pair_init_second_device(&alice, "dev_a22_3b", dev_b_pass)
        .await;
    assert_eq!(pair_json["status"], json!("pending_approval"));
    let sas = pair_json["pairing_sas"].as_str().unwrap().to_owned();
    assert_is_8x4_base32_sas(&sas);
    assert_eq!(pair_json["pairing_digest_hex"].as_str().unwrap().len(), 64);

    // Approve Device B via --sas
    h.advance_totp();
    let at = h.totp_code(&alice.totp_secret);
    let mut ain =
        ScriptedSecretInput::from_stdin_lines([&at, &alice.dev_passphrase, &alice.root_passphrase]);
    let app_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "device",
                "pair-approve",
                "--device-id",
                "dev_a22_3b",
                "--sas",
                &sas,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ain,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(app_json["roster_seq"], json!(2));
    assert!(
        app_json["activated_device_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "dev_a22_3b")
    );

    // Grant Device B workspace access & prove it passes DPoP-protected workspace status
    h.advance_totp();
    let adt = h.totp_code(&alice.totp_secret);
    let mut adin = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &adt]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--target-device-id",
                "dev_a22_3b",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut adin,
        )
        .await
        .unwrap();

    h.advance_totp();
    let bt = h.totp_code(&alice.totp_secret);
    let mut bin = ScriptedSecretInput::from_stdin_lines([dev_b_pass, &bt]);
    let st_b = h
        .run_cli(
            &dev_b_cfg,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_a22_3b",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bin,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(st_b["authority_seq"], json!(1));
}

#[tokio::test]
async fn t1_f22_cli_offline_recovery_key_recovers_root_and_replaces_lost_device() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f22_4", "dev_a22_4_lost", true).await;
    let rec_key = alice.recovery_key_bech32m.clone().unwrap();

    // Device A lost; Device C logs in and runs pair-init (pending_approval)
    let dev_c_pass = "DevPass-DeviceC-22!";
    let (dev_c_cfg, pair_c) = h
        .pair_init_second_device(&alice, "dev_a22_4_new", dev_c_pass)
        .await;
    assert_eq!(pair_c["status"], json!("pending_approval"));

    // Run `veil identity recover --activate-device dev_a22_4_new`
    let new_root_pass = "NewRootPass-Recovered-2026!";
    h.advance_totp();
    let rt = h.totp_code(&alice.totp_secret);
    let mut rin = ScriptedSecretInput::from_stdin_lines([&rt, dev_c_pass, &rec_key, new_root_pass]);
    let rec_json = h
        .run_cli(
            &dev_c_cfg,
            &[
                "--json",
                "identity",
                "recover",
                "--activate-device",
                "dev_a22_4_new",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rin,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(
        rec_json["root_public_key_b64"].as_str().unwrap(),
        alice.root_pk_b64.as_deref().unwrap()
    );
    assert_eq!(rec_json["roster_seq"], json!(2));
    assert_eq!(rec_json["activated_device_id"], json!("dev_a22_4_new"));
    assert!(
        rec_json["revoked_device_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "dev_a22_4_lost")
    );

    // Device C works immediately on DPoP-protected call (`identity show`)
    let mut no_in = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let show_c = h
        .run_cli(&dev_c_cfg, &["--json", "identity", "show"], &mut no_in)
        .await
        .unwrap()
        .json();
    assert_eq!(show_c["roster_seq"], json!(2));
    assert_eq!(show_c["local_root_keystore_present"], json!(true));
}

#[tokio::test]
async fn t1_f22_cli_workspace_status_displays_verified_authority_seq_text_and_json() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_f22_5", "dev_a22_5", true).await;
    let bob = h.create_actor("bob_f22_5", "dev_b22_5", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Status Display WS").await;

    // Before add-member: authority_seq == 1
    let st1_json = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st1_json["authority_seq"], json!(1));
    assert_eq!(st1_json["wkek_commitment_verified"], json!(true));

    h.advance_totp();
    let t1 = h.totp_code(&alice.totp_secret);
    let mut in1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t1]);
    let st1_txt = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in1,
        )
        .await
        .unwrap();
    assert!(st1_txt.stdout.contains("authority_seq:      1"));
    assert!(st1_txt.stdout.contains("wkek_commitment:    verified"));

    // After add-member: authority_seq == 2
    h.add_member(&alice, &ws_id, &bob, "viewer").await;
    let st2_json = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st2_json["authority_seq"], json!(2));
    assert_eq!(st2_json["wkek_commitment_verified"], json!(true));

    h.advance_totp();
    let t2 = h.totp_code(&alice.totp_secret);
    let mut in2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t2]);
    let st2_txt = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in2,
        )
        .await
        .unwrap();
    assert!(st2_txt.stdout.contains("authority_seq:      2"));
}

// ============================================================================
// TIER 2 — ADVERSARIAL & BOUNDARY TESTS (20 tests: 5 F18 + 5 F19 + 5 F20 + 5 F22)
// ============================================================================

#[tokio::test]
async fn t2_f18_root_keystore_wrong_passphrase_fails_closed_with_zero_secret_leak() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_18_1", "dev_a218_1", true).await;
    let (_b_cfg, pair_b) = h
        .pair_init_second_device(&alice, "dev_a218_1b", "DevPass-1b!")
        .await;
    let sas = pair_b["pairing_sas"].as_str().unwrap().to_owned();
    let wrong_pw = "CANARY-WRONG-ROOT-PW-18-1!";

    h.counters.reset();
    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut inp = ScriptedSecretInput::from_stdin_lines([&t, &alice.dev_passphrase, wrong_pw]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "device",
                "pair-approve",
                "--device-id",
                "dev_a218_1b",
                "--sas",
                &sas,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CliError::Crypto(CryptoError::AuthenticationFailed)
    ));
    assert_eq!(h.counters.roster(), 0);
    assert_eq!(h.counters.authority(), 0);
    assert_no_canary_leak(&err.to_string(), &[&alice.root_passphrase, wrong_pw]);
}

#[tokio::test]
async fn t2_f18_root_keystore_tampered_aad_field_user_id_or_rpk_fails_aead_auth() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_18_2", "dev_a218_2", true).await;
    let store = SessionStore::new(alice.config_dir.clone());
    let ks_path = store.root_keystore_path(&UserId::new(&alice.user_id).unwrap());
    let orig = EncryptedAccountRootKeystore::load(&ks_path).unwrap();
    let reg = PurgeRegistry::new();

    // Tamper user_id in AAD
    let mut tampered_uid = orig.clone();
    tampered_uid.user_id = "usr_tampered_evil".to_owned();
    let e1 = tampered_uid
        .with_unlocked_signing_key(
            &SecretText::new(&alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |_| Ok(()),
        )
        .unwrap_err();
    assert!(matches!(
        e1,
        CliError::Crypto(CryptoError::AuthenticationFailed)
    ));

    // Tamper root_public_key_b64 in AAD
    let mut tampered_rpk = orig;
    tampered_rpk.root_public_key_b64 = BASE64_STANDARD.encode([0xAAu8; 32]);
    let e2 = tampered_rpk
        .with_unlocked_signing_key(
            &SecretText::new(&alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |_| Ok(()),
        )
        .unwrap_err();
    assert!(matches!(
        e2,
        CliError::Crypto(CryptoError::AuthenticationFailed)
    ));
}

#[tokio::test]
async fn t2_f18_root_keystore_symlink_target_or_symlink_identities_dir_rejected_nofollow() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let h = IdentityHarness::start().await;
        let alice = h.create_actor("alice_t2_18_3", "dev_a218_3", false).await;
        let decoy = h.work_dir.path().join("decoy_target.txt");
        fs::write(&decoy, b"DO_NOT_OVERWRITE").unwrap();

        let store = SessionStore::new(alice.config_dir.clone());
        let uid = UserId::new(&alice.user_id).unwrap();
        let ks_path = store.root_keystore_path(&uid);
        let ids_dir = ks_path.parent().unwrap();
        fs::create_dir_all(ids_dir).unwrap();
        symlink(&decoy, &ks_path).unwrap();

        // Direct load fails closed via O_NOFOLLOW
        assert!(matches!(
            EncryptedAccountRootKeystore::load(&ks_path).unwrap_err(),
            CliError::Config(_)
        ));

        // CLI `identity init` fails closed with 0 POST /v1/identity/root & decoy untouched
        h.counters.reset();
        h.advance_totp();
        let t = h.totp_code(&alice.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            &t,
            &alice.dev_passphrase,
            &alice.root_passphrase,
        ]);
        let res = h
            .run_cli(
                &alice.config_dir,
                &[
                    "--json",
                    "identity",
                    "init",
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await;
        assert!(res.is_err());
        assert_eq!(h.counters.root(), 0);
        assert_eq!(fs::read(&decoy).unwrap(), b"DO_NOT_OVERWRITE");

        // Symlinked identities/ directory also rejected (non-vacuous falsifiable checks)
        let bob = h.create_actor("bob_t2_18_3", "dev_b218_3", false).await;
        let bob_store = SessionStore::new(bob.config_dir.clone());
        let bob_ks = bob_store.root_keystore_path(&UserId::new(&bob.user_id).unwrap());
        let decoy_dir = h.work_dir.path().join("decoy_dir");
        fs::create_dir_all(&decoy_dir).unwrap();
        symlink(&decoy_dir, bob_ks.parent().unwrap()).unwrap();

        // 1. `load_optional` returns Ok(None) on normal ENOENT, so Err(CliError::Config)
        //    mentioning symlink proves parent-directory symlink rejection specifically.
        match EncryptedAccountRootKeystore::load_optional(&bob_ks) {
            Err(CliError::Config(msg)) => {
                let lower = msg.to_ascii_lowercase();
                assert!(
                    lower.contains("symlink") || lower.contains("non-symlinked"),
                    "expected symlink rejection message, got: {msg}"
                );
            }
            other => panic!(
                "expected Err(CliError::Config) on symlinked identities/ dir, got: {other:?}"
            ),
        }

        // 2. Plant a genuine valid encrypted keystore JSON inside decoy_dir at bob's filename
        //    so removing O_NOFOLLOW would succeed with Ok(...) instead of hitting ENOENT;
        //    `load(&bob_ks)` must STILL fail with Err(CliError::Config) mentioning symlink.
        let valid_actor = h.create_actor("carol_t2_18_3", "dev_c218_3", true).await;
        let valid_store = SessionStore::new(valid_actor.config_dir.clone());
        let valid_ks_path =
            valid_store.root_keystore_path(&UserId::new(&valid_actor.user_id).unwrap());
        let valid_ks_bytes = fs::read(&valid_ks_path).unwrap();
        let decoy_bob_ks = decoy_dir.join(bob_ks.file_name().unwrap());
        fs::write(&decoy_bob_ks, &valid_ks_bytes).unwrap();
        match EncryptedAccountRootKeystore::load(&bob_ks) {
            Err(CliError::Config(msg)) => {
                let lower = msg.to_ascii_lowercase();
                assert!(
                    lower.contains("symlink") || lower.contains("non-symlinked"),
                    "expected symlink rejection message on load() with valid decoy keystore, got: {msg}"
                );
            }
            other => panic!(
                "expected Err(CliError::Config) on load() via symlinked identities/ dir, got: {other:?}"
            ),
        }

        // 3. Remove the decoy file, reset counters, and invoke CLI `identity init` for bob
        //    against the symlinked identities/ dir: must fail closed with 0 POST /v1/identity/root
        //    and leave decoy_dir completely empty.
        fs::remove_file(&decoy_bob_ks).unwrap();
        assert_eq!(fs::read_dir(&decoy_dir).unwrap().count(), 0);
        h.counters.reset();
        h.advance_totp();
        let bob_t = h.totp_code(&bob.totp_secret);
        let mut bob_inp = ScriptedSecretInput::from_stdin_lines([
            &bob_t,
            &bob.dev_passphrase,
            &bob.root_passphrase,
        ]);
        let bob_init_res = h
            .run_cli(
                &bob.config_dir,
                &[
                    "--json",
                    "identity",
                    "init",
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut bob_inp,
            )
            .await;
        assert!(
            bob_init_res.is_err(),
            "CLI identity init must fail closed when identities/ is a symlink"
        );
        assert_eq!(h.counters.root(), 0);
        assert_eq!(
            fs::read_dir(&decoy_dir).unwrap().count(),
            0,
            "decoy_dir must remain completely empty after rejected identity init"
        );
    }
}

#[tokio::test]
async fn t2_f18_root_keystore_corrupt_json_bad_version_unknown_field_or_tampered_ct_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let p_trunc = dir.path().join("trunc.root.keystore.json");
    fs::write(&p_trunc, b"{ \"format_version\": 1").unwrap();
    assert!(EncryptedAccountRootKeystore::load(&p_trunc).is_err());

    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_18_4", "dev_a218_4", true).await;
    let store = SessionStore::new(alice.config_dir.clone());
    let ks_path = store.root_keystore_path(&UserId::new(&alice.user_id).unwrap());
    let orig_json: Value = serde_json::from_str(&fs::read_to_string(&ks_path).unwrap()).unwrap();

    // Unsupported format_version: 99
    let p_v99 = dir.path().join("v99.root.keystore.json");
    let mut v99 = orig_json.clone();
    v99["format_version"] = json!(99);
    fs::write(&p_v99, serde_json::to_vec(&v99).unwrap()).unwrap();
    assert!(EncryptedAccountRootKeystore::load(&p_v99).is_err());

    // Unknown extra field (deny_unknown_fields)
    let p_extra = dir.path().join("extra.root.keystore.json");
    let mut extra = orig_json.clone();
    extra["unknown_extra_field"] = json!("evil");
    fs::write(&p_extra, serde_json::to_vec(&extra).unwrap()).unwrap();
    assert!(EncryptedAccountRootKeystore::load(&p_extra).is_err());

    // Tampered ciphertext byte fails AEAD auth without modifying file
    let p_ct = dir.path().join("ct.root.keystore.json");
    let mut ct_json = orig_json;
    let mut ct_bytes = BASE64_STANDARD
        .decode(ct_json["encrypted_private_key_b64"].as_str().unwrap())
        .unwrap();
    let last_idx = ct_bytes.len() - 1;
    ct_bytes[last_idx] ^= 0xFF;
    ct_json["encrypted_private_key_b64"] = Value::String(BASE64_STANDARD.encode(ct_bytes));
    let ct_raw = serde_json::to_vec(&ct_json).unwrap();
    fs::write(&p_ct, &ct_raw).unwrap();
    let loaded_ct = EncryptedAccountRootKeystore::load(&p_ct).unwrap();
    let reg = PurgeRegistry::new();
    assert!(matches!(
        loaded_ct
            .with_unlocked_signing_key(
                &SecretText::new(&alice.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |_| Ok(()),
            )
            .unwrap_err(),
        CliError::Crypto(CryptoError::AuthenticationFailed)
    ));
    assert_eq!(fs::read(&p_ct).unwrap(), ct_raw);
}

#[tokio::test]
async fn t2_f18_root_keystore_never_caches_rsk_across_invocations_and_ephemeral_only() {
    fn scan_dir(dir: &Path, canaries: &[&str]) {
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                scan_dir(&p, canaries);
            } else {
                let text = String::from_utf8_lossy(&fs::read(&p).unwrap()).into_owned();
                assert_no_canary_leak(&text, canaries);
            }
        }
    }

    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_18_5", "dev_a218_5a", true).await;
    let (_b_cfg, _app) = h
        .pair_and_approve_second_device(&alice, "dev_a218_5b", "DevPass-5b!")
        .await;

    // Scan every file under alice.config_dir for zero plaintext passphrase or recovery key
    let rec_key = alice.recovery_key_bech32m.as_deref().unwrap();
    scan_dir(
        &alice.config_dir,
        &[&alice.root_passphrase, &alice.dev_passphrase, rec_key],
    );

    // Subsequent root-signed operation with wrong root passphrase fails closed
    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut inp = ScriptedSecretInput::from_stdin_lines([&t, &alice.dev_passphrase, "WrongRoot!"]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "ShouldFail",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CliError::Crypto(CryptoError::AuthenticationFailed)
    ));
}

#[tokio::test]
async fn t2_f19_compromised_server_rpk_mismatch_vs_workspace_authority_triggers_identity_key_mismatch()
 {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_19_1", "dev_a219_1", true).await;
    let bob = h.create_actor("bob_t2_19_1", "dev_b219_1", true).await;
    let ws_id = h.create_signed_workspace(&alice, "RPK Mismatch WS").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    let alice_pins =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let pin_before = alice_pins
        .get_pin(&h.proxy_url, &UserId::new(&bob.user_id).unwrap())
        .unwrap()
        .unwrap();

    let bob_uid = bob.user_id.clone();
    let fake_rpk = BASE64_STANDARD.encode([0x44u8; 32]);
    h.counters.reset();
    h.set_mutator(move |m, p, mut b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_uid}/devices/public-keys")) {
            if let Some(ri) = b.get_mut("root_identity").and_then(Value::as_object_mut) {
                ri.insert(
                    "root_public_key_b64".to_owned(),
                    Value::String(fake_rpk.clone()),
                );
            }
            if let Some(rs) = b.get_mut("roster_statement").and_then(Value::as_object_mut) {
                rs.insert("root_pk_b64".to_owned(), Value::String(fake_rpk.clone()));
            }
        }
        b
    });

    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut inp = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                &bob.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap_err();
    assert!(err.has_error_code(ERR_IDENTITY_KEY_MISMATCH));
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();

    let pin_after = alice_pins
        .get_pin(&h.proxy_url, &UserId::new(&bob.user_id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        pin_after.root_public_key_b64,
        pin_before.root_public_key_b64
    );
}

#[tokio::test]
async fn t2_f19_compromised_server_roster_rollback_triggers_device_roster_rollback() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_19_2", "dev_a219_2", true).await;
    let bob = h.create_actor("bob_t2_19_2", "dev_b219_2_1", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Rollback WS").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // Capture Bob's genuine seq=1 response
    let cap_seq1: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_c = Arc::clone(&cap_seq1);
    let bob_uid_c = bob.user_id.clone();
    h.set_mutator(move |m, p, b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_uid_c}/devices/public-keys")) {
            *cap_c.lock().unwrap() = Some(b.clone());
        }
        b
    });
    h.advance_totp();
    let t1 = h.totp_code(&alice.totp_secret);
    let mut in1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t1]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                &bob.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in1,
        )
        .await
        .unwrap();
    h.clear_mutator();
    let seq1_resp = cap_seq1.lock().unwrap().clone().unwrap();

    // Bob pairs 2nd device (seq=2), Alice pins seq=2
    let _ = h
        .pair_and_approve_second_device(&bob, "dev_b219_2_2", "DevPass-B2!")
        .await;
    h.advance_totp();
    let t2 = h.totp_code(&alice.totp_secret);
    let mut in2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t2]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                "dev_b219_2_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in2,
        )
        .await
        .unwrap();

    // Proxy replays seq=1 -> DEVICE_ROSTER_ROLLBACK, 0 shares
    h.counters.reset();
    let bob_uid = bob.user_id.clone();
    h.set_mutator(move |m, p, b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_uid}/devices/public-keys")) {
            return seq1_resp.clone();
        }
        b
    });
    h.advance_totp();
    let t3 = h.totp_code(&alice.totp_secret);
    let mut in3 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t3]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                "dev_b219_2_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in3,
        )
        .await
        .unwrap_err();
    assert!(err.has_error_code(ERR_DEVICE_ROSTER_ROLLBACK));
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();
}

#[tokio::test]
async fn t2_f19_compromised_server_roster_equivocation_triggers_device_roster_equivocation() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_19_3", "dev_a219_3", true).await;
    let bob = h.create_actor("bob_t2_19_3", "dev_b219_3", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Equivocation WS").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // Capture Bob's seq=1 response so Alice pins seq=1
    let cap_seq1: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_c = Arc::clone(&cap_seq1);
    let bob_uid_c = bob.user_id.clone();
    h.set_mutator(move |m, p, b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_uid_c}/devices/public-keys")) {
            *cap_c.lock().unwrap() = Some(b.clone());
        }
        b
    });
    h.advance_totp();
    let t1 = h.totp_code(&alice.totp_secret);
    let mut in1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t1]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                &bob.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in1,
        )
        .await
        .unwrap();
    h.clear_mutator();
    let seq1_resp = cap_seq1.lock().unwrap().clone().unwrap();

    // Sign a conflicting valid seq=1 statement with Bob's RSK_u (different issued_at -> different hash!)
    let bob_store = SessionStore::new(bob.config_dir.clone());
    let bob_rks = EncryptedAccountRootKeystore::load(
        &bob_store.root_keystore_path(&UserId::new(&bob.user_id).unwrap()),
    )
    .unwrap();
    let orig_dto: DeviceRosterStatementDto =
        serde_json::from_value(seq1_resp["roster_statement"].clone()).unwrap();
    let orig_st = orig_dto.to_statement().unwrap();
    let reg = PurgeRegistry::new();
    let equiv = bob_rks
        .with_unlocked_signing_key(
            &SecretText::new(&bob.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |rsk| {
                Ok(sign_device_roster_statement(
                    UnsignedDeviceRosterStatement {
                        user_id: bob.user_id.clone(),
                        root_generation: 1,
                        roster_seq: 1,
                        prev_hash: [0u8; 32],
                        issued_at: orig_st.issued_at + 42,
                        entries: orig_st.entries.clone(),
                    },
                    rsk,
                )?)
            },
        )
        .unwrap();
    let equiv_hash_hex = hex::encode(hash_device_roster_statement(&equiv).unwrap());
    let equiv_in = DeviceRosterStatementInputDto::from_statement(&equiv);
    let mut equiv_json = seq1_resp["roster_statement"].clone();
    equiv_json["issued_at"] = json!(equiv_in.issued_at);
    equiv_json["signature_b64"] = json!(equiv_in.signature_b64);
    equiv_json["statement_hash_hex"] = json!(equiv_hash_hex);

    h.counters.reset();
    let bob_uid = bob.user_id.clone();
    h.set_mutator(move |m, p, mut b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_uid}/devices/public-keys")) {
            b["roster_statement"] = equiv_json.clone();
            b["roster_statements"] = json!([equiv_json.clone()]);
        }
        b
    });
    h.advance_totp();
    let t2 = h.totp_code(&alice.totp_secret);
    let mut in2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t2]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                &bob.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in2,
        )
        .await
        .unwrap_err();
    assert!(err.has_error_code(ERR_DEVICE_ROSTER_EQUIVOCATION));
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();
}

#[tokio::test]
async fn t2_f19_compromised_server_device_key_substitution_and_unauthorized_device_injection_triggers_unverified()
 {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_19_4", "dev_a219_4", true).await;
    let bob = h.create_actor("bob_t2_19_4", "dev_b219_4", true).await;
    let ws_id = h.create_signed_workspace(&alice, "KeySub Inject WS").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // (a) X25519 key substitution
    h.counters.reset();
    let bob_u = bob.user_id.clone();
    let fake_x = BASE64_STANDARD.encode([0x66u8; 32]);
    h.set_mutator(move |m, p, mut b| {
        if m == "GET"
            && p.contains(&format!("/v1/users/{bob_u}/devices/public-keys"))
            && let Some(devs) = b.get_mut("devices").and_then(Value::as_array_mut)
        {
            for d in devs {
                d["public_key_b64"] = Value::String(fake_x.clone());
            }
        }
        b
    });
    h.advance_totp();
    let t1 = h.totp_code(&alice.totp_secret);
    let mut in1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t1]);
    let e_sub = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                &bob.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in1,
        )
        .await
        .unwrap_err();
    assert!(e_sub.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));
    assert_eq!(h.counters.envelopes(), 0);
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();

    // (b) Unauthorized rogue device injection
    h.counters.reset();
    let bob_u = bob.user_id.clone();
    h.set_mutator(move |m, p, mut b| {
        if m == "GET"
            && p.contains(&format!("/v1/users/{bob_u}/devices/public-keys"))
            && let Some(devs) = b.get_mut("devices").and_then(Value::as_array_mut)
            && let Some(first) = devs.first().cloned()
        {
            let mut rogue = first;
            rogue["device_id"] = json!("dev_rogue_spy");
            devs.push(rogue);
        }
        b
    });
    h.advance_totp();
    let t2 = h.totp_code(&alice.totp_secret);
    let mut in2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t2]);
    let e_inj = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                &bob.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in2,
        )
        .await
        .unwrap_err();
    assert!(e_inj.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));
    assert_eq!(h.counters.envelopes(), 0);
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();
}

#[test]
fn t2_f19_pq_floor_downgrade_and_symlink_identity_pins_file_rejected_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let pin_store = IdentityPinStore::new(dir.path().join("identity_pins.json"));
    let uid = UserId::new("usr_pq_floor").unwrap();
    let server = "http://127.0.0.1:8080";
    let now = Utc::now();

    let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let rpk = rsk.verifying_key().unwrap();
    let entry_pq = DeviceRosterEntry {
        device_id: "dev_pq_1".to_owned(),
        status: RosterDeviceStatus::Active,
        kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: [0x11; 32],
        public_key_mlkem: vec![0x22; 1184],
        device_signing_pk: [0x33; 32],
        enrolled_at: now.timestamp(),
        revoked_at: None,
    };
    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: uid.as_str().to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: now.timestamp(),
            entries: vec![entry_pq],
        },
        &rsk,
    )
    .unwrap();
    let h1 = hash_device_roster_statement(&s1).unwrap();
    let _ = pin_store
        .verify_and_update_roster_chain(server, &uid, &[s1], Some(&rpk), now)
        .unwrap();

    // Downgrade same device_id from X25519MlKem768 -> X25519 at seq=2 -> DEVICE_ROSTER_UNVERIFIED
    let entry_downgraded = DeviceRosterEntry {
        device_id: "dev_pq_1".to_owned(),
        status: RosterDeviceStatus::Active,
        kem_algorithm: RosterKemAlgorithm::X25519,
        public_key_x25519: [0x11; 32],
        public_key_mlkem: Vec::new(),
        device_signing_pk: [0x33; 32],
        enrolled_at: now.timestamp(),
        revoked_at: None,
    };
    let s2_down = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: uid.as_str().to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: now.timestamp() + 10,
            entries: vec![entry_downgraded],
        },
        &rsk,
    )
    .unwrap();
    let err = pin_store
        .verify_and_update_roster_chain(server, &uid, &[s2_down], Some(&rpk), now)
        .unwrap_err();
    assert!(err.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));

    // Symlink trap on identity_pins.json fails closed via O_NOFOLLOW leaving decoy untouched
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dir = tempfile::tempdir().unwrap();
        let decoy = sym_dir.path().join("decoy_pins.txt");
        fs::write(&decoy, b"KEEP_INTACT").unwrap();
        let sym_pins = sym_dir.path().join("identity_pins.json");
        symlink(&decoy, &sym_pins).unwrap();
        let ps = IdentityPinStore::new(sym_pins);
        assert!(matches!(
            ps.load_snapshot().unwrap_err(),
            CliError::Config(_)
        ));
        let empty_snap = pin_store.load_snapshot().unwrap();
        assert!(matches!(
            ps.save_snapshot(&empty_snap).unwrap_err(),
            CliError::Config(_)
        ));
        assert_eq!(fs::read(&decoy).unwrap(), b"KEEP_INTACT");
    }
}

#[test]
fn t2_f20_unsupported_workspace_state_version_0_and_99_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(dir.path().to_path_buf()));
    fs::create_dir_all(ws_store.dir()).unwrap();

    for bad_ver in [0u32, 99u32] {
        let ws_id = WorkspaceId::new(format!("ws_bad_v{bad_ver}")).unwrap();
        let raw = serde_json::to_vec(&json!({
            "version": bad_ver,
            "workspace_id": ws_id.as_str(),
            "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "manifest_blob_id": "blob_1",
            "mounted_at": Utc::now(),
        }))
        .unwrap();
        let path = ws_store.state_path(&ws_id);
        fs::write(&path, &raw).unwrap();
        assert!(matches!(
            ws_store.load_optional_v2(&ws_id).unwrap_err(),
            CliError::Config(_)
        ));
        assert_eq!(fs::read(&path).unwrap(), raw);
    }
}

#[test]
fn t2_f20_symlinked_workspace_state_file_rejected_nofollow_on_read_and_write() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use veil_cli::{LocalWorkspaceStateV2, WorkspaceSecurityPinV2};
        let dir = tempfile::tempdir().unwrap();
        let ws_store =
            WorkspaceStateStore::from_session_store(&SessionStore::new(dir.path().to_path_buf()));
        fs::create_dir_all(ws_store.dir()).unwrap();
        let decoy = dir.path().join("decoy_ws.txt");
        fs::write(&decoy, b"WS_DECOY").unwrap();
        let ws_id = WorkspaceId::new("ws_sym_trap").unwrap();
        symlink(&decoy, ws_store.state_path(&ws_id)).unwrap();

        assert!(matches!(
            ws_store.load_optional_v2(&ws_id).unwrap_err(),
            CliError::Config(_)
        ));
        let st = LocalWorkspaceStateV2 {
            version: WORKSPACE_STATE_VERSION_V2,
            workspace_id: ws_id.as_str().to_owned(),
            manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            manifest_blob_id: Some("blob_1".to_owned()),
            mounted_at: Utc::now(),
            pending_wkek_envelopes: vec![],
            security_pin: WorkspaceSecurityPinV2::default(),
        };
        assert!(matches!(
            ws_store.save_v2(&ws_id, &st).unwrap_err(),
            CliError::Config(_)
        ));
        assert_eq!(fs::read(&decoy).unwrap(), b"WS_DECOY");
    }
}

#[test]
fn t2_f20_corrupt_or_truncated_v2_json_fails_closed_and_leaves_no_tmp_files() {
    let dir = tempfile::tempdir().unwrap();
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(dir.path().to_path_buf()));
    fs::create_dir_all(ws_store.dir()).unwrap();
    let ws_id = WorkspaceId::new("ws_corrupt_v2").unwrap();
    fs::write(
        ws_store.state_path(&ws_id),
        b"{\"version\": 2, \"workspace_id\":",
    )
    .unwrap();
    assert!(matches!(
        ws_store.load_optional_v2(&ws_id).unwrap_err(),
        CliError::Serialization(_)
    ));
    assert_no_tmp_files(ws_store.dir());
}

#[tokio::test]
async fn t2_f20_v2_pin_detects_genesis_wk_version_or_authority_genesis_hash_tampering() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_20_4", "dev_a220_4", true).await;
    let ws_id = h
        .create_signed_workspace(&alice, "Genesis Pin Tamper")
        .await;
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let pin_before = ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin;

    h.set_mutator(|m, p, mut b| {
        if m == "GET"
            && p.ends_with("/authority")
            && let Some(stmts) = b.get_mut("statements").and_then(Value::as_array_mut)
        {
            for s in stmts {
                s["genesis_wk_version"] = json!(99);
            }
        }
        b
    });
    let err = h.status_ws(&alice, &ws_id).await.unwrap_err();
    assert!(err.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID));
    h.clear_mutator();

    let pin_after = ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin;
    assert_eq!(pin_after, pin_before);
}

#[tokio::test]
async fn t2_f20_v2_pin_detects_wkek_commitment_rollback_or_same_version_equivocation() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_20_5", "dev_a220_5", true).await;
    let ws_id = h.create_signed_workspace(&alice, "WKEK Pin Rollback").await;

    // Capture v1 commitment, then rotate to v2 so local v2 pin has highest_wk_version == 2
    let cap_v1: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_c = Arc::clone(&cap_v1);
    h.set_mutator(move |m, p, b| {
        if m == "POST" && p == "/v1/keys/envelopes/retrieve" {
            *cap_c.lock().unwrap() = Some(b["wkek_commitment"].clone());
        }
        b
    });
    let _ = h.status_ws(&alice, &ws_id).await.unwrap();
    h.clear_mutator();
    let v1_comm = cap_v1.lock().unwrap().clone().unwrap();

    h.advance_totp();
    let rt = h.totp_code(&alice.totp_secret);
    let mut rin = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &rt]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rin,
        )
        .await
        .unwrap();

    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let pin_v2 = ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin;
    assert_eq!(pin_v2.highest_wk_version, Some(2));

    // (a) Replay wk_version=1 commitment -> WKEK_COMMITMENT_INVALID
    h.set_mutator(move |m, p, mut b| {
        if m == "POST" && p == "/v1/keys/envelopes/retrieve" {
            b["wkek_commitment"] = v1_comm.clone();
        }
        b
    });
    assert!(
        h.status_ws(&alice, &ws_id)
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.clear_mutator();

    // (b) Equivocate commitment_hash_hex at wk_version=2 -> WKEK_COMMITMENT_INVALID
    h.set_mutator(|m, p, mut b| {
        if m == "POST"
            && p == "/v1/keys/envelopes/retrieve"
            && let Some(c) = b.get_mut("wkek_commitment").and_then(Value::as_object_mut)
        {
            c.insert(
                "commitment_hash_hex".to_owned(),
                Value::String("ab".repeat(32)),
            );
        }
        b
    });
    assert!(
        h.status_ws(&alice, &ws_id)
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.clear_mutator();

    assert_eq!(
        ws_store
            .load_optional_v2(&ws_core)
            .unwrap()
            .unwrap()
            .security_pin,
        pin_v2
    );
}

#[tokio::test]
async fn t2_f22_cli_device_pair_approve_wrong_sas_fails_closed_leaves_device_pending() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_22_1", "dev_a222_1a", true).await;
    let (_b_cfg, pair_b) = h
        .pair_init_second_device(&alice, "dev_a222_1b", "DevPass-221b!")
        .await;
    let sas = pair_b["pairing_sas"].as_str().unwrap().to_owned();
    let bad_sas = format!(
        "{}{}",
        if sas.starts_with('A') { 'B' } else { 'A' },
        &sas[1..]
    );

    h.counters.reset();
    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    // Note: SAS checked BEFORE reading root passphrase -> pass only [totp, dev_pass] (or unused root)!
    let mut inp =
        ScriptedSecretInput::from_stdin_lines([&t, &alice.dev_passphrase, &alice.root_passphrase]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "device",
                "pair-approve",
                "--device-id",
                "dev_a222_1b",
                "--sas",
                &bad_sas,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap_err();
    assert!(err.has_error_code(ERR_DEVICE_PAIRING_SAS_MISMATCH));
    assert_eq!(h.counters.roster(), 0);
}

#[tokio::test]
async fn t2_f22_cli_pending_device_blocked_with_403_dpop_device_revoked_until_approved() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_22_2", "dev_a222_2a", true).await;
    let ws_id = h.create_signed_workspace(&alice, "Pending Block WS").await;

    let dev_b_pass = "DevPass-222b!";
    let (dev_b_cfg, _pair_b) = h
        .pair_init_second_device(&alice, "dev_a222_2b", dev_b_pass)
        .await;

    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut inp = ScriptedSecretInput::from_stdin_lines([dev_b_pass, &t]);
    let err = h
        .run_cli(
            &dev_b_cfg,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_a222_2b",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap_err();
    assert_eq!(err.http_status(), Some(403));
    assert_eq!(err.server_code(), Some("DPOP_DEVICE_REVOKED"));
}

#[tokio::test]
async fn t2_f22_cli_identity_init_duplicate_rejected_409_root_identity_already_exists() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_22_3", "dev_a222_3", true).await;
    let store = SessionStore::new(alice.config_dir.clone());
    let ks_path = store.root_keystore_path(&UserId::new(&alice.user_id).unwrap());
    let ks_before = fs::read(&ks_path).unwrap();

    // (a) Second CLI `identity init` on same config dir fails locally without overwriting keystore
    h.counters.reset();
    h.advance_totp();
    let t1 = h.totp_code(&alice.totp_secret);
    let mut in1 =
        ScriptedSecretInput::from_stdin_lines([&t1, &alice.dev_passphrase, &alice.root_passphrase]);
    let e_local = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "init",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in1,
        )
        .await
        .unwrap_err();
    assert!(matches!(e_local, CliError::InvalidInput(_)));
    assert_eq!(h.counters.root(), 0);
    assert_eq!(fs::read(&ks_path).unwrap(), ks_before);

    // (b) Direct POST /v1/identity/root hits 409 ROOT_IDENTITY_ALREADY_EXISTS
    let sess = store.load_for_server(&h.proxy_url).unwrap();
    let mut api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let ks = EncryptedDeviceKeystore::load(
        &store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let reg = PurgeRegistry::new();
    let dpop = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), dpop.clone());
    h.advance_totp();
    let st_code = h.totp_code(&alice.totp_secret);
    let step = api
        .totp_verify(&sess.access_token, &SecretText::new(&st_code))
        .await
        .unwrap();
    let rsk2 = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let rpk2_b64 = BASE64_STANDARD.encode(rsk2.verifying_key().unwrap().as_bytes());
    let g_stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: h.clock.now().timestamp(),
            entries: vec![],
        },
        &rsk2,
    )
    .unwrap();
    let e_srv = api
        .register_identity_root(
            &sess.access_token,
            Some(&step.step_up_token),
            &rpk2_b64,
            &DeviceRosterStatementInputDto::from_statement(&g_stmt),
        )
        .await
        .unwrap_err();
    dpop.purge_now();
    assert_eq!(e_srv.http_status(), Some(409));
    assert_eq!(e_srv.server_code(), Some("ROOT_IDENTITY_ALREADY_EXISTS"));
}

#[tokio::test]
async fn t2_f22_cli_identity_pin_invalid_hex_or_mismatched_fingerprint_fails_closed() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_22_4", "dev_a222_4", true).await;
    let bob = h.create_actor("bob_t2_22_4", "dev_b222_4", true).await;
    let pin_path =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()))
            .path()
            .to_path_buf();
    let before = fs::read(&pin_path).unwrap();

    // Invalid hex / short length -> InvalidInput
    let mut no_in1 = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let e_hex = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "pin",
                "--user-id",
                &bob.user_id,
                "--root-fingerprint",
                "not-valid-hex!",
                "--root-public-key-b64",
                bob.root_pk_b64.as_deref().unwrap(),
            ],
            &mut no_in1,
        )
        .await
        .unwrap_err();
    assert!(matches!(e_hex, CliError::InvalidInput(_)));

    // Valid 64-hex but mismatched fingerprint -> IDENTITY_KEY_MISMATCH
    let mut no_in2 = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let e_mis = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "pin",
                "--user-id",
                &bob.user_id,
                "--root-fingerprint",
                &"00".repeat(32),
                "--root-public-key-b64",
                bob.root_pk_b64.as_deref().unwrap(),
            ],
            &mut no_in2,
        )
        .await
        .unwrap_err();
    assert!(e_mis.has_error_code(ERR_IDENTITY_KEY_MISMATCH));
    assert_eq!(fs::read(&pin_path).unwrap(), before);
}

#[tokio::test]
async fn t2_f22_cli_identity_recover_corrupted_bech32m_checksum_or_wrong_recovery_key_fails_closed()
{
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t2_22_5", "dev_a222_5a", true).await;
    let rec_key = alice.recovery_key_bech32m.clone().unwrap();
    let dev_b_pass = "DevPass-RecFail-225!";
    let (dev_b_cfg, _) = h
        .pair_init_second_device(&alice, "dev_a222_5b", dev_b_pass)
        .await;

    // (a) Flip last character in Bech32m recovery key -> fails checksum with 0 roster POSTs
    let mut corrupted = rec_key.clone();
    let last_ch = corrupted.pop().unwrap();
    corrupted.push(if last_ch == 'q' { 'p' } else { 'q' });

    h.counters.reset();
    h.advance_totp();
    let t1 = h.totp_code(&alice.totp_secret);
    let mut in1 =
        ScriptedSecretInput::from_stdin_lines([&t1, dev_b_pass, &corrupted, "NewRootPass!"]);
    let e_chk = h
        .run_cli(
            &dev_b_cfg,
            &[
                "--json",
                "identity",
                "recover",
                "--activate-device",
                "dev_a222_5b",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in1,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        e_chk,
        CliError::Crypto(_) | CliError::InvalidInput(_)
    ));
    assert_eq!(h.counters.roster(), 0);
    assert_no_canary_leak(&e_chk.to_string(), &[&corrupted]);

    // (b) Valid-checksum Recovery Key from a DIFFERENT 32-byte seed -> IDENTITY_KEY_MISMATCH, 0 roster POSTs, zero leak
    let other_seed =
        veil_crypto::SecretBuffer::from_vec(vec![0x5Au8; 32], MemoryLockPolicy::NoLock).unwrap();
    let wrong_rec = encode_recovery_key_bech32m(&other_seed).unwrap();
    h.counters.reset();
    h.advance_totp();
    let t2 = h.totp_code(&alice.totp_secret);
    let mut in2 =
        ScriptedSecretInput::from_stdin_lines([&t2, dev_b_pass, &wrong_rec, "NewRootPass!"]);
    let e_wrong = h
        .run_cli(
            &dev_b_cfg,
            &[
                "--json",
                "identity",
                "recover",
                "--activate-device",
                "dev_a222_5b",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in2,
        )
        .await
        .unwrap_err();
    assert!(e_wrong.has_error_code(ERR_IDENTITY_KEY_MISMATCH));
    assert_eq!(h.counters.roster(), 0);
    assert_no_canary_leak(&e_wrong.to_string(), &[&wrong_rec]);
}

// ============================================================================
// TIER 3 — PAIRWISE INTEGRATION TESTS (5 tests: T3-06, T3-20, T3-21, T3-25, T3-26)
// ============================================================================

#[test]
fn t3_06_f4_f18_recovery_bech32m_hkdf_domain_sep_and_root_keystore_aad() {
    let dir = tempfile::tempdir().unwrap();
    let seed =
        veil_crypto::SecretBuffer::from_vec(vec![0x3Cu8; 32], MemoryLockPolicy::NoLock).unwrap();
    let encoded_lower = encode_recovery_key_bech32m(&seed).unwrap();
    let encoded_upper = encoded_lower.to_ascii_uppercase();

    // Case-insensitive Bech32m decode roundtrip
    let dec_l = decode_recovery_key_bech32m(&encoded_lower, MemoryLockPolicy::NoLock).unwrap();
    let dec_u = decode_recovery_key_bech32m(&encoded_upper, MemoryLockPolicy::NoLock).unwrap();

    // Same Recovery Key for User A vs User B derives DISTINCT RPKs (CC-16 domain separation)
    let rsk_a =
        derive_recovery_ed25519_key(&dec_l, "usr_domain_a", MemoryLockPolicy::NoLock).unwrap();
    let rsk_a_upper =
        derive_recovery_ed25519_key(&dec_u, "usr_domain_a", MemoryLockPolicy::NoLock).unwrap();
    let rsk_b =
        derive_recovery_ed25519_key(&dec_l, "usr_domain_b", MemoryLockPolicy::NoLock).unwrap();
    assert_eq!(
        rsk_a.verifying_key().unwrap().as_bytes(),
        rsk_a_upper.verifying_key().unwrap().as_bytes()
    );
    assert_ne!(
        rsk_a.verifying_key().unwrap().as_bytes(),
        rsk_b.verifying_key().unwrap().as_bytes()
    );

    // Seal into root keystore via recover_from_recovery_key_and_seal_with_policy and verify AAD binding
    let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();
    let pw = SecretText::new("RootPass-T3-06!");
    let reg = PurgeRegistry::new();
    let ks_a = EncryptedAccountRootKeystore::recover_from_recovery_key_and_seal_with_policy(
        &UserId::new("usr_domain_a").unwrap(),
        &SecretText::new(encoded_upper),
        &pw,
        fast_kdf,
        MemoryLockPolicy::NoLock,
        &reg,
    )
    .unwrap();
    let ks_path = dir.path().join("usr_domain_a.root.keystore.json");
    ks_a.save(&ks_path).unwrap();
    let loaded = EncryptedAccountRootKeystore::load(&ks_path).unwrap();
    assert_eq!(
        loaded.root_public_key_b64,
        BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes())
    );

    // Tampering user_id breaks §3.1.2 AAD
    let mut bad = loaded;
    bad.user_id = "usr_domain_b".to_owned();
    let reg = PurgeRegistry::new();
    assert!(matches!(
        bad.with_unlocked_signing_key(&pw, MemoryLockPolicy::NoLock, &reg, |_| Ok(()))
            .unwrap_err(),
        CliError::Crypto(CryptoError::AuthenticationFailed)
    ));
}

#[test]
fn t3_20_f19_f15_identity_pin_store_six_adversarial_probes_and_nofollow() {
    let dir = tempfile::tempdir().unwrap();
    let pin_store = IdentityPinStore::new(dir.path().join("identity_pins.json"));
    let uid = UserId::new("usr_six_probes").unwrap();
    let server = "http://127.0.0.1:9999";
    let now = Utc::now();

    let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let rpk = rsk.verifying_key().unwrap();
    let evil_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let evil_rpk = evil_rsk.verifying_key().unwrap();

    let d1 = DeviceRosterEntry {
        device_id: "dev_1".to_owned(),
        status: RosterDeviceStatus::Active,
        kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: [0x11; 32],
        public_key_mlkem: vec![0x22; 1184],
        device_signing_pk: [0x33; 32],
        enrolled_at: now.timestamp(),
        revoked_at: None,
    };
    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: uid.as_str().to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: now.timestamp(),
            entries: vec![d1.clone()],
        },
        &rsk,
    )
    .unwrap();
    let h1 = hash_device_roster_statement(&s1).unwrap();

    let d2 = DeviceRosterEntry {
        device_id: "dev_2".to_owned(),
        status: RosterDeviceStatus::Active,
        kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: [0x44; 32],
        public_key_mlkem: vec![0x55; 1184],
        device_signing_pk: [0x66; 32],
        enrolled_at: now.timestamp() + 5,
        revoked_at: None,
    };
    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: uid.as_str().to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: now.timestamp() + 5,
            entries: vec![d1.clone(), d2.clone()],
        },
        &rsk,
    )
    .unwrap();
    let h2 = hash_device_roster_statement(&s2).unwrap();

    // Establish seq=2 pin
    let _ = pin_store
        .verify_and_update_roster_chain(server, &uid, &[s1.clone(), s2.clone()], Some(&rpk), now)
        .unwrap();

    // Probe 1: RPK mismatch
    let s_evil = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: uid.as_str().to_owned(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: now.timestamp() + 10,
            entries: vec![d1.clone(), d2.clone()],
        },
        &evil_rsk,
    )
    .unwrap();
    assert!(
        pin_store
            .verify_and_update_roster_chain(server, &uid, &[s_evil], Some(&rpk), now)
            .unwrap_err()
            .has_error_code(ERR_IDENTITY_KEY_MISMATCH)
    );
    let _ = evil_rpk;

    // Probe 2: Roster rollback (replay seq=1)
    assert!(
        pin_store
            .verify_and_update_roster_chain(server, &uid, &[s1], Some(&rpk), now)
            .unwrap_err()
            .has_error_code(ERR_DEVICE_ROSTER_ROLLBACK)
    );

    // Probe 3: Equivocation (different valid seq=2)
    let s2_equiv = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: uid.as_str().to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: now.timestamp() + 99,
            entries: vec![d1.clone(), d2.clone()],
        },
        &rsk,
    )
    .unwrap();
    assert!(
        pin_store
            .verify_and_update_roster_chain(server, &uid, &[s2_equiv], Some(&rpk), now)
            .unwrap_err()
            .has_error_code(ERR_DEVICE_ROSTER_EQUIVOCATION)
    );

    // Probe 4: Anti-stripping (server omits root_identity/roster for pinned user)
    assert!(
        pin_store
            .verify_server_roster_response(server, &uid, None, None, &[], Some(&rpk), now)
            .unwrap_err()
            .has_error_code(ERR_IDENTITY_KEY_MISMATCH)
    );

    // Probe 5: Empty statement list / unverified tamper
    assert!(
        pin_store
            .verify_and_update_roster_chain(server, &uid, &[], Some(&rpk), now)
            .unwrap_err()
            .has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED)
    );

    // Probe 6: PQ floor downgrade (dev_1 downgraded from X25519MlKem768 -> X25519)
    let d1_down = DeviceRosterEntry {
        kem_algorithm: RosterKemAlgorithm::X25519,
        public_key_mlkem: Vec::new(),
        ..d1
    };
    let s3_down = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: uid.as_str().to_owned(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: now.timestamp() + 20,
            entries: vec![d1_down, d2],
        },
        &rsk,
    )
    .unwrap();
    assert!(
        pin_store
            .verify_and_update_roster_chain(server, &uid, &[s3_down], Some(&rpk), now)
            .unwrap_err()
            .has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED)
    );
}

#[tokio::test]
async fn t3_21_f20_f12_f13_v1_to_v2_migration_and_four_regression_probes() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t3_21", "dev_a321", true).await;
    let bob = h.create_actor("bob_t3_21", "dev_b321", true).await;
    let ws_id = h.create_signed_workspace(&alice, "V1->V2 Probes").await;
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));

    // Pre-seed v1 state on disk, then migrate via `workspace status`
    let cur = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    fs::write(
        ws_store.state_path(&ws_core),
        serde_json::to_vec(&json!({
            "version": 1,
            "workspace_id": ws_id,
            "manifest_resource_id": cur.manifest_resource_id,
            "manifest_blob_id": cur.manifest_blob_id,
            "mounted_at": cur.mounted_at,
        }))
        .unwrap(),
    )
    .unwrap();

    // Advance to authority_seq=2 & wk_version=2
    let cap_auth1: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_comm1: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let ca = Arc::clone(&cap_auth1);
    let cc = Arc::clone(&cap_comm1);
    h.set_mutator(move |m, p, b| {
        if m == "GET" && p.ends_with("/authority") {
            *ca.lock().unwrap() = Some(b.clone());
        }
        if m == "POST" && p == "/v1/keys/envelopes/retrieve" {
            *cc.lock().unwrap() = Some(b["wkek_commitment"].clone());
        }
        b
    });
    let _ = h.status_ws(&alice, &ws_id).await.unwrap();
    h.clear_mutator();
    let auth1_resp = cap_auth1.lock().unwrap().clone().unwrap();
    let comm1_val = cap_comm1.lock().unwrap().clone().unwrap();

    h.add_member(&alice, &ws_id, &bob, "editor").await;
    h.advance_totp();
    let rt = h.totp_code(&alice.totp_secret);
    let mut rin = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &rt]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rin,
        )
        .await
        .unwrap();

    let v2_pin = ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin;
    assert_eq!(v2_pin.last_authority_seq, Some(2));
    assert_eq!(v2_pin.highest_wk_version, Some(2));

    // Probe 1: Authority rollback (replay seq=1)
    let auth1_c = auth1_resp.clone();
    h.set_mutator(move |m, p, b| {
        if m == "GET" && p.ends_with("/authority") {
            return auth1_c.clone();
        }
        b
    });
    assert!(
        h.status_ws(&alice, &ws_id)
            .await
            .unwrap_err()
            .has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID)
    );
    h.clear_mutator();

    // Probe 2: Genesis hash / signed transcript field tamper
    h.set_mutator(|m, p, mut b| {
        if m == "GET"
            && p.ends_with("/authority")
            && let Some(stmts) = b.get_mut("statements").and_then(Value::as_array_mut)
            && let Some(first) = stmts.first_mut()
        {
            first["genesis_wk_version"] = json!(77);
        }
        b
    });
    assert!(
        h.status_ws(&alice, &ws_id)
            .await
            .unwrap_err()
            .has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID)
    );
    h.clear_mutator();

    // Probe 3: Commitment rollback (replay v1)
    h.set_mutator(move |m, p, mut b| {
        if m == "POST" && p == "/v1/keys/envelopes/retrieve" {
            b["wkek_commitment"] = comm1_val.clone();
        }
        b
    });
    assert!(
        h.status_ws(&alice, &ws_id)
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.clear_mutator();

    // Probe 4: Commitment equivocation at v2
    h.set_mutator(|m, p, mut b| {
        if m == "POST"
            && p == "/v1/keys/envelopes/retrieve"
            && let Some(c) = b.get_mut("wkek_commitment").and_then(Value::as_object_mut)
        {
            c.insert(
                "commitment_hash_hex".to_owned(),
                Value::String("ee".repeat(32)),
            );
        }
        b
    });
    assert!(
        h.status_ws(&alice, &ws_id)
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.clear_mutator();

    // v2 pin intact after all 4 probes
    assert_eq!(
        ws_store
            .load_optional_v2(&ws_core)
            .unwrap()
            .unwrap()
            .security_pin,
        v2_pin
    );
}

#[tokio::test]
async fn t3_25_f18_f22_f10_identity_init_pair_init_wrong_then_right_sas_and_status() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t3_25", "dev_a325_a", true).await;
    let bob = h.create_actor("bob_t3_25", "dev_b325", true).await;
    let ws_id = h.create_signed_workspace(&alice, "T3-25 Pairing WS").await;

    // 1. Device B pair-init -> pending_approval & blocked 403 DPOP_DEVICE_REVOKED
    let dev_b_pass = "DevPass-325b!";
    let (dev_b_cfg, pair_b) = h
        .pair_init_second_device(&alice, "dev_a325_b", dev_b_pass)
        .await;
    let sas = pair_b["pairing_sas"].as_str().unwrap().to_owned();

    h.advance_totp();
    let bt1 = h.totp_code(&alice.totp_secret);
    let mut bin1 = ScriptedSecretInput::from_stdin_lines([dev_b_pass, &bt1]);
    let e_pending = h
        .run_cli(
            &dev_b_cfg,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_a325_b",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bin1,
        )
        .await
        .unwrap_err();
    assert_eq!(e_pending.http_status(), Some(403));
    assert_eq!(e_pending.server_code(), Some("DPOP_DEVICE_REVOKED"));

    // 2. Wrong SAS -> DEVICE_PAIRING_SAS_MISMATCH, 0 roster POSTs
    h.counters.reset();
    let bad_sas = format!(
        "{}{}",
        if sas.starts_with('A') { 'B' } else { 'A' },
        &sas[1..]
    );
    h.advance_totp();
    let wt = h.totp_code(&alice.totp_secret);
    let mut win =
        ScriptedSecretInput::from_stdin_lines([&wt, &alice.dev_passphrase, &alice.root_passphrase]);
    assert!(
        h.run_cli(
            &alice.config_dir,
            &[
                "--json",
                "device",
                "pair-approve",
                "--device-id",
                "dev_a325_b",
                "--sas",
                &bad_sas,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut win,
        )
        .await
        .unwrap_err()
        .has_error_code(ERR_DEVICE_PAIRING_SAS_MISMATCH)
    );
    assert_eq!(h.counters.roster(), 0);

    // 3. Right SAS -> roster_seq == 2, Device B granted & passes workspace status
    h.advance_totp();
    let rt = h.totp_code(&alice.totp_secret);
    let mut rin =
        ScriptedSecretInput::from_stdin_lines([&rt, &alice.dev_passphrase, &alice.root_passphrase]);
    let app = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "device",
                "pair-approve",
                "--device-id",
                "dev_a325_b",
                "--sas",
                &sas,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rin,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(app["roster_seq"], json!(2));

    h.advance_totp();
    let adt = h.totp_code(&alice.totp_secret);
    let mut adin = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &adt]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--target-device-id",
                "dev_a325_b",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut adin,
        )
        .await
        .unwrap();

    h.advance_totp();
    let bt2 = h.totp_code(&alice.totp_secret);
    let mut bin2 = ScriptedSecretInput::from_stdin_lines([dev_b_pass, &bt2]);
    let st_b = h
        .run_cli(
            &dev_b_cfg,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_a325_b",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bin2,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(st_b["authority_seq"], json!(1));

    // 4. Legacy workspace-level role route returns 409 SIGNED_AUTHORITY_REQUIRED while resource-scoped role succeeds
    let store = SessionStore::new(alice.config_dir.clone());
    let sess = store.load_for_server(&h.proxy_url).unwrap();
    let mut api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let ks = EncryptedDeviceKeystore::load(
        &store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let reg = PurgeRegistry::new();
    let dpop = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), dpop.clone());
    h.advance_totp();
    let stc = h.totp_code(&alice.totp_secret);
    let step = api
        .totp_verify(&sess.access_token, &SecretText::new(&stc))
        .await
        .unwrap();

    let e_leg = api
        .assign_workspace_role(
            &sess.access_token,
            Some(&step.step_up_token),
            &WorkspaceId::new(&ws_id).unwrap(),
            &UserId::new(&bob.user_id).unwrap(),
            "viewer",
        )
        .await
        .unwrap_err();
    assert_eq!(e_leg.http_status(), Some(409));
    assert!(e_leg.has_error_code(ERR_SIGNED_AUTHORITY_REQUIRED));

    // Resource-scoped role on a non-manifest resource STILL succeeds
    api.assign_resource_role(
        &sess.access_token,
        Some(&step.step_up_token),
        &WorkspaceId::new(&ws_id).unwrap(),
        &ResourceId::new("res_custom_doc_325").unwrap(),
        &UserId::new(&bob.user_id).unwrap(),
        "viewer",
    )
    .await
    .unwrap();
    dpop.purge_now();
}

#[tokio::test]
async fn t3_26_f18_f19_f22_identity_show_and_explicit_pin_trust_upgrade() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t3_26", "dev_a326", true).await;
    let bob = h.create_actor("bob_t3_26", "dev_b326_1", true).await;
    let ws_id = h.create_signed_workspace(&alice, "T3-26 Pin Upgrade").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;
    let _ = h.status_ws(&alice, &ws_id).await.unwrap();

    // Alice upgrades Bob's pin to explicit_verified
    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut pin_in = ScriptedSecretInput::from_stdin_lines([&t, &alice.dev_passphrase]);
    let pj = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "pin",
                "--user-id",
                &bob.user_id,
                "--workspace-id",
                &ws_id,
                "--root-fingerprint",
                bob.root_fp.as_deref().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut pin_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(pj["trust_level"], json!("explicit_verified"));

    // Bob pairs Device 2 (roster_seq 1 -> 2); Alice's explicit_verified pin survives & advances!
    let _ = h
        .pair_and_approve_second_device(&bob, "dev_b326_2", "DevPass-B326-2!")
        .await;
    h.advance_totp();
    let t2 = h.totp_code(&alice.totp_secret);
    let mut ad_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t2]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                "dev_b326_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in,
        )
        .await
        .unwrap();

    let alice_pins =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let bp = alice_pins
        .get_pin(&h.proxy_url, &UserId::new(&bob.user_id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(bp.trust_level, IdentityTrustLevel::ExplicitVerified);
    assert_eq!(bp.last_verified_roster_seq, 2);

    // MITM key substitution on Bob's Device 2 is blocked fail-closed!
    let bob_uid = bob.user_id.clone();
    let fake_x = BASE64_STANDARD.encode([0x77u8; 32]);
    h.set_mutator(move |m, p, mut b| {
        if m == "GET"
            && p.contains(&format!("/v1/users/{bob_uid}/devices/public-keys"))
            && let Some(devs) = b.get_mut("devices").and_then(Value::as_array_mut)
        {
            for d in devs {
                if d["device_id"] == "dev_b326_2" {
                    d["public_key_b64"] = Value::String(fake_x.clone());
                }
            }
        }
        b
    });
    h.advance_totp();
    let t3 = h.totp_code(&alice.totp_secret);
    let mut ad_in2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t3]);
    assert!(
        h.run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--target-device-id",
                "dev_b326_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in2,
        )
        .await
        .unwrap_err()
        .has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED)
    );
    h.clear_mutator();
}

// ============================================================================
// TIER 4 — REAL-WORLD CLI WORKLOADS (4 tests: T4-03, T4-04, T4-06, T4-13)
// ============================================================================

#[tokio::test]
async fn t4_03_cli_single_device_loss_offline_recovery_key_zero_identity_break() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t4_03", "dev_alice_sole", true).await;
    let bob = h.create_actor("bob_t4_03", "dev_bob_403", true).await;
    let ws_id = h
        .create_signed_workspace(&alice, "Single Device Loss WS")
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;
    let _ = h.status_ws(&bob, &ws_id).await.unwrap();
    let rec_key = alice.recovery_key_bech32m.clone().unwrap();

    // Alice loses sole Device A (simulate total hardware loss — fresh Device C config dir)
    let dev_c_pass = "DevPass-Alice-DeviceC-403!";
    let (dev_c_cfg, pair_c) = h
        .pair_init_second_device(&alice, "dev_alice_c_403", dev_c_pass)
        .await;
    assert_eq!(pair_c["status"], json!("pending_approval"));

    // Condition (b) atomic recovery: revokes lost sole Device A, activates Device C, marks workspace stale!
    let new_root_pass = "NewRootPass-Alice-403!";
    h.advance_totp();
    let rt = h.totp_code(&alice.totp_secret);
    let mut rin = ScriptedSecretInput::from_stdin_lines([&rt, dev_c_pass, &rec_key, new_root_pass]);
    let rec_json = h
        .run_cli(
            &dev_c_cfg,
            &[
                "--json",
                "identity",
                "recover",
                "--activate-device",
                "dev_alice_c_403",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rin,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rec_json["roster_seq"], json!(2));
    assert_eq!(rec_json["activated_device_id"], json!("dev_alice_c_403"));
    assert!(
        rec_json["affected_stale_workspace_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == &ws_id)
    );

    // Lost Device A is permanently locked out (401/403)
    let e_lost = h.status_ws(&alice, &ws_id).await.unwrap_err();
    assert!(matches!(e_lost.http_status(), Some(401 | 403)));

    // Bob's workspace status sees stale, rotates WKEK cleanly to v2 (wrapping Device C!), ZERO identity break!
    let bob_st = h.status_ws(&bob, &ws_id).await.unwrap().json();
    assert_eq!(bob_st["wkek_epoch_status"], json!("stale"));

    let ws2_id = {
        // Alice on Device C (active Owner!) can also create/manage workspaces with exact same RPK_alice!
        h.advance_totp();
        let ct = h.totp_code(&alice.totp_secret);
        let mut cin = ScriptedSecretInput::from_stdin_lines([&ct, dev_c_pass, new_root_pass]);
        let ws2 = h
            .run_cli(
                &dev_c_cfg,
                &[
                    "--json",
                    "workspace",
                    "create",
                    "--name",
                    "Post Recovery WS",
                    "--device-id",
                    "dev_alice_c_403",
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut cin,
            )
            .await
            .unwrap()
            .json();
        ws2["workspace_id"].as_str().unwrap().to_owned()
    };

    // Alice on Device C adds Bob to ws2_id and encrypts a doc; Bob opens it with ZERO identity break!
    h.advance_totp();
    let amt = h.totp_code(&alice.totp_secret);
    let mut amin = ScriptedSecretInput::from_stdin_lines([dev_c_pass, &amt, new_root_pass]);
    let _ = h
        .run_cli(
            &dev_c_cfg,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &ws2_id,
                "--user-id",
                &bob.user_id,
                "--role",
                "editor",
                "--member-root-pk",
                bob.root_pk_b64.as_deref().unwrap(),
                "--device-id",
                "dev_alice_c_403",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut amin,
        )
        .await
        .unwrap();

    let src = h.work_dir.path().join("recovered_doc.txt");
    fs::write(&src, b"hello from recovered Device C").unwrap();
    h.advance_totp();
    let et = h.totp_code(&alice.totp_secret);
    let mut ein = ScriptedSecretInput::from_stdin_lines([dev_c_pass, &et]);
    let enc = h
        .run_cli(
            &dev_c_cfg,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws2_id,
                "--input",
                src.to_str().unwrap(),
                "--virtual-path",
                "/recovered_doc.txt",
                "--device-id",
                "dev_alice_c_403",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ein,
        )
        .await
        .unwrap()
        .json();
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();

    let out_file = h.work_dir.path().join("bob_reads_c.txt");
    h.advance_totp();
    let ot = h.totp_code(&bob.totp_secret);
    let mut oin = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &ot]);
    let _ = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws2_id,
                "--resource-id",
                &res_id,
                "--output",
                out_file.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut oin,
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read(&out_file).unwrap(),
        b"hello from recovered Device C"
    );

    // Bob's IdentityPinStore confirms Alice's RPK_u NEVER changed & roster_seq advanced cleanly to 2!
    let bob_pins = IdentityPinStore::from_session_store(&SessionStore::new(bob.config_dir.clone()));
    let alice_pin = bob_pins
        .get_pin(&h.proxy_url, &UserId::new(&alice.user_id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(alice_pin.root_generation, 1);
    assert_eq!(alice_pin.last_verified_roster_seq, 2);
    assert_eq!(alice_pin.root_public_key_b64, alice.root_pk_b64.unwrap());
}

#[tokio::test]
async fn t4_04_cli_break_glass_root_reset_first_device_activation_and_coowner_repin() {
    let h = IdentityHarness::start().await;
    let global_admin = h
        .bootstrap_admin_actor("gadmin_t4_04", "dev_gadmin_404")
        .await;
    let alice = h.create_actor("alice_t4_04", "dev_alice_404", true).await;
    let bob = h.create_actor("bob_t4_04", "dev_bob_404_g1", true).await;

    let ws_id = h
        .create_signed_workspace(&alice, "Break-Glass Reset WS")
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;
    let _ = h.status_ws(&alice, &ws_id).await.unwrap();

    // Generate Bob's new gen-2 Recovery Key -> derive gen-2 RPK_bob'
    let gen2_seed =
        veil_crypto::SecretBuffer::from_vec(vec![0x9Au8; 32], MemoryLockPolicy::NoLock).unwrap();
    let bob_gen2_rec = encode_recovery_key_bech32m(&gen2_seed).unwrap();
    let bob_gen2_rsk =
        derive_recovery_ed25519_key(&gen2_seed, &bob.user_id, MemoryLockPolicy::NoLock).unwrap();
    let bob_gen2_rpk = bob_gen2_rsk.verifying_key().unwrap();
    let bob_gen2_rpk_b64 = BASE64_STANDARD.encode(bob_gen2_rpk.as_bytes());
    let bob_gen2_fp = sha256_hex(bob_gen2_rpk.as_bytes());

    // GlobalAdmin executes POST /v1/identity/root/reset for Bob (root_generation 1 -> 2)
    let admin_store = SessionStore::new(global_admin.config_dir.clone());
    let admin_sess = admin_store.load_for_server(&h.proxy_url).unwrap();
    let mut admin_api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let admin_ks = EncryptedDeviceKeystore::load(
        &admin_store.device_keystore_path(&DeviceId::new(&global_admin.device_id).unwrap()),
    )
    .unwrap();
    let reg = PurgeRegistry::new();
    let admin_dpop = reg.register_secret(
        admin_ks
            .unlock(&SecretText::new(&global_admin.dev_passphrase), &reg)
            .unwrap(),
    );
    admin_api.set_dpop_signer(
        DeviceId::new(&global_admin.device_id).unwrap(),
        admin_dpop.clone(),
    );
    h.advance_totp();
    let adm_t = h.totp_code(&global_admin.totp_secret);
    let adm_step = admin_api
        .totp_verify(&admin_sess.access_token, &SecretText::new(&adm_t))
        .await
        .unwrap();
    let reset_resp = admin_api
        .admin_reset_identity_root(
            &admin_sess.access_token,
            Some(&adm_step.step_up_token),
            &UserId::new(&bob.user_id).unwrap(),
            &bob_gen2_rpk_b64,
        )
        .await
        .unwrap();
    admin_dpop.purge_now();
    assert_eq!(reset_resp.root_identity.root_generation, 2);
    assert!(reset_resp.affected_stale_workspace_ids.contains(&ws_id));

    // Bob enrolls first gen-2 device (`0` active -> §3.3.3 condition (a) recovery-activation!)
    let bob_g2_pass = "DevPass-Bob-Gen2-404!";
    let (bob_g2_cfg, pair_g2) = h
        .pair_init_second_device(&bob, "dev_bob_404_g2", bob_g2_pass)
        .await;
    assert_eq!(pair_g2["status"], json!("pending_approval"));

    let bob_g2_root_pass = "RootPass-Bob-Gen2-404!";
    h.advance_totp();
    let bt = h.totp_code(&bob.totp_secret);
    let mut bin =
        ScriptedSecretInput::from_stdin_lines([&bt, bob_g2_pass, &bob_gen2_rec, bob_g2_root_pass]);
    let rec_g2 = h
        .run_cli(
            &bob_g2_cfg,
            &[
                "--json",
                "identity",
                "recover",
                "--activate-device",
                "dev_bob_404_g2",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bin,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rec_g2["root_generation"], json!(2));
    assert_eq!(rec_g2["roster_seq"], json!(1));
    assert_eq!(rec_g2["activated_device_id"], json!("dev_bob_404_g2"));

    // Alice tries to rotate WKEK BEFORE repinning Bob -> MUST fail closed IDENTITY_KEY_MISMATCH!
    h.advance_totp();
    let at1 = h.totp_code(&alice.totp_secret);
    let mut ain1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &at1]);
    let e_mis = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ain1,
        )
        .await
        .unwrap_err();
    assert!(e_mis.has_error_code(ERR_IDENTITY_KEY_MISMATCH));

    // Alice explicitly repins Bob's gen-2 fingerprint online (fetches root_generation == 2 from server),
    // updates authority statement (`RPK_bob'`), and rotates WKEK!
    h.advance_totp();
    let pin_t = h.totp_code(&alice.totp_secret);
    let mut pin_in = ScriptedSecretInput::from_stdin_lines([&pin_t, &alice.dev_passphrase]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "pin",
                "--user-id",
                &bob.user_id,
                "--workspace-id",
                &ws_id,
                "--root-fingerprint",
                &bob_gen2_fp,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut pin_in,
        )
        .await
        .unwrap();

    // Update Bob's member_root_pk in WorkspaceAuthorityStatement (valid while WKEK is stale!)
    {
        let alice_store = SessionStore::new(alice.config_dir.clone());
        let sess = alice_store.load_for_server(&h.proxy_url).unwrap();
        let mut api = VeilApiClient::new(&h.server_url)
            .unwrap()
            .with_clock(h.cli_clock());
        let ks = EncryptedDeviceKeystore::load(
            &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
        )
        .unwrap();
        let dpop = reg.register_secret(
            ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), dpop.clone());
        let ws_core = WorkspaceId::new(&ws_id).unwrap();
        let auth_chain = api
            .get_workspace_authority(&sess.access_token, &ws_core, None)
            .await
            .unwrap();
        let prev = auth_chain
            .statements
            .last()
            .unwrap()
            .to_statement()
            .unwrap();
        let prev_hash = hash_workspace_authority_statement(&prev).unwrap();
        let mut next_members = prev.members.clone();
        for m in &mut next_members {
            if m.user_id == bob.user_id {
                m.member_root_pk = bob_gen2_rpk.as_bytes().to_vec();
            }
        }
        let alice_rks = EncryptedAccountRootKeystore::load(
            &alice_store.root_keystore_path(&UserId::new(&alice.user_id).unwrap()),
        )
        .unwrap();
        let now_ts = h.clock.now().timestamp();
        let next_auth = alice_rks
            .with_unlocked_signing_key(
                &SecretText::new(&alice.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |rsk| {
                    Ok(sign_workspace_authority_statement(
                        UnsignedWorkspaceAuthorityStatement {
                            workspace_id: ws_id.clone(),
                            authority_seq: prev.authority_seq + 1,
                            prev_hash,
                            genesis_wk_version: prev.genesis_wk_version,
                            issued_at: now_ts,
                            signer_user_id: alice.user_id.clone(),
                            members: next_members,
                        },
                        rsk,
                    )?)
                },
            )
            .unwrap();
        h.advance_totp();
        let st_c = h.totp_code(&alice.totp_secret);
        let step = api
            .totp_verify(&sess.access_token, &SecretText::new(&st_c))
            .await
            .unwrap();
        let _ = api
            .append_workspace_authority(
                &sess.access_token,
                Some(&step.step_up_token),
                &ws_core,
                &veil_cli::WorkspaceAuthorityStatementInputDto::from_statement(&next_auth),
            )
            .await
            .unwrap();
        dpop.purge_now();
    }

    h.advance_totp();
    let rt = h.totp_code(&alice.totp_secret);
    let mut rin = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &rt]);
    let rot_ok = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rin,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_ok["new_wk_version"], json!(2));

    // Bob's gen-2 device regains access cleanly!
    h.advance_totp();
    let b_st_t = h.totp_code(&bob.totp_secret);
    let mut b_st_in = ScriptedSecretInput::from_stdin_lines([bob_g2_pass, &b_st_t]);
    let bob_st = h
        .run_cli(
            &bob_g2_cfg,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_bob_404_g2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut b_st_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(bob_st["wk_version"], json!(2));
    assert_eq!(bob_st["wkek_epoch_status"], json!("active"));
}

#[tokio::test]
async fn t4_06_cli_pre_adr005_rolling_workspace_upgrade_v1_to_v2_and_phase3() {
    // Part 1: Rolling compat (`require_signed_rosters = false`)
    // Bootstrap unbootstrapped GlobalAdmin (NO identity init yet) to manage legacy unsigned workspace!
    let h = IdentityHarness::start_with_opts(false).await;
    let http = reqwest::Client::new();
    let admin_pw = "Pw-alice_t4_06-Admin!2026";
    let resp = http
        .post(format!("{}/v1/admin/bootstrap", h.server_url))
        .header(BOOTSTRAP_TOKEN_HEADER, "story-184-id-bootstrap-token-32b!!")
        .json(&json!({ "username": "alice_t4_06", "password": admin_pw }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let body: Value = resp.json().await.unwrap();
    let alice_uid = body["user_id"].as_str().unwrap().to_owned();
    let alice_cfg = h.work_dir.path().join("cfg_alice_t4_06_dev_alice_406");
    let alice_dev_pw = "DevPass-alice_t4_06-2026!".to_owned();
    let alice_root_pw = "RootPass-alice_t4_06-2026!".to_owned();
    let mut lin = ScriptedSecretInput::from_stdin_lines([admin_pw]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &[
                "--json",
                "login",
                "--username",
                "alice_t4_06",
                "--password-stdin",
            ],
            &mut lin,
        )
        .await
        .unwrap();
    let mut tenr = ScriptedSecretInput::from_stdin_lines([admin_pw]);
    let totp_enr = h
        .run_cli(
            &alice_cfg,
            &["--json", "totp", "enroll", "--password-stdin"],
            &mut tenr,
        )
        .await
        .unwrap()
        .json();
    let alice_totp = totp_enr["secret_base32"].as_str().unwrap().to_owned();
    h.advance_totp();
    let cc = h.totp_code(&alice_totp);
    let mut cin = ScriptedSecretInput::from_stdin_lines([&cc]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &["--json", "totp", "confirm", "--code-stdin"],
            &mut cin,
        )
        .await
        .unwrap();
    h.advance_totp();
    let dt = h.totp_code(&alice_totp);
    let mut din = ScriptedSecretInput::from_stdin_lines([&alice_dev_pw, &dt]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_alice_406",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut din,
        )
        .await
        .unwrap();
    let alice = TestActor {
        username: "alice_t4_06".to_owned(),
        user_id: alice_uid,
        device_id: "dev_alice_406".to_owned(),
        config_dir: alice_cfg,
        password: admin_pw.to_owned(),
        dev_passphrase: alice_dev_pw,
        root_passphrase: alice_root_pw,
        totp_secret: alice_totp,
        root_pk_b64: None,
        root_fp: None,
        identity_sas: None,
        recovery_key_bech32m: None,
    };
    let bob = h.create_actor("bob_t4_06", "dev_bob_406", true).await;
    let carol = h.create_actor("carol_t4_06", "dev_carol_406", true).await;

    // Create legacy unsigned workspace and rotate WKEK 1 -> 2 BEFORE bootstrapping signed identity
    let ws_id = h.create_legacy_workspace(&alice, "Legacy Rolling WS").await;
    h.advance_totp();
    let r1_t = h.totp_code(&alice.totp_secret);
    let mut r1_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &r1_t]);
    let rot1 = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut r1_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot1["new_wk_version"], json!(2));

    // Owner initializes identity (`veil identity init`)
    h.advance_totp();
    let id_t = h.totp_code(&alice.totp_secret);
    let mut id_in = ScriptedSecretInput::from_stdin_lines([
        &id_t,
        &alice.dev_passphrase,
        &alice.root_passphrase,
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "init",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut id_in,
        )
        .await
        .unwrap();

    // Owner upgrades legacy workspace at wk_version=2 by publishing genesis WorkspaceAuthorityStatement[1]
    // with genesis_wk_version == 3, then adds Bob (seq=2) & Carol (seq=3) preserving genesis_wk_version == 3
    // BEFORE next rotate-wkek!
    {
        let store = SessionStore::new(alice.config_dir.clone());
        let sess = store.load_for_server(&h.proxy_url).unwrap();
        let mut api = VeilApiClient::new(&h.server_url)
            .unwrap()
            .with_clock(h.cli_clock());
        let ks = EncryptedDeviceKeystore::load(
            &store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
        )
        .unwrap();
        let reg = PurgeRegistry::new();
        let dpop = reg.register_secret(
            ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), dpop.clone());
        let alice_rks = EncryptedAccountRootKeystore::load(
            &store.root_keystore_path(&UserId::new(&alice.user_id).unwrap()),
        )
        .unwrap();
        let alice_rpk = alice_rks.root_verifying_key().unwrap();
        let now_ts = h.clock.now().timestamp();
        let genesis_auth = alice_rks
            .with_unlocked_signing_key(
                &SecretText::new(&alice.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |rsk| {
                    Ok(sign_workspace_authority_statement(
                        UnsignedWorkspaceAuthorityStatement {
                            workspace_id: ws_id.clone(),
                            authority_seq: 1,
                            prev_hash: [0u8; 32],
                            genesis_wk_version: 3,
                            issued_at: now_ts,
                            signer_user_id: alice.user_id.clone(),
                            members: vec![WorkspaceAuthorityMember {
                                user_id: alice.user_id.clone(),
                                role: WorkspaceAuthorityRole::Owner,
                                member_root_pk: alice_rpk.as_bytes().to_vec(),
                            }],
                        },
                        rsk,
                    )?)
                },
            )
            .unwrap();
        h.advance_totp();
        let st_c = h.totp_code(&alice.totp_secret);
        let step = api
            .totp_verify(&sess.access_token, &SecretText::new(&st_c))
            .await
            .unwrap();
        let _ = api
            .append_workspace_authority(
                &sess.access_token,
                Some(&step.step_up_token),
                &WorkspaceId::new(&ws_id).unwrap(),
                &veil_cli::WorkspaceAuthorityStatementInputDto::from_statement(&genesis_auth),
            )
            .await
            .unwrap();
        // Append authority_seq 2 (add Bob) & authority_seq 3 (add Carol) BEFORE rotate-wkek (CC-01: genesis_wk_version == 3 preserved!)
        let h1 = hash_workspace_authority_statement(&genesis_auth).unwrap();
        let bob_pk = BASE64_STANDARD
            .decode(bob.root_pk_b64.as_deref().unwrap())
            .unwrap();
        let carol_pk = BASE64_STANDARD
            .decode(carol.root_pk_b64.as_deref().unwrap())
            .unwrap();
        let mut members2 = vec![
            WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: alice_rpk.as_bytes().to_vec(),
            },
            WorkspaceAuthorityMember {
                user_id: bob.user_id.clone(),
                role: WorkspaceAuthorityRole::Editor,
                member_root_pk: bob_pk,
            },
        ];
        members2.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
        let auth2 = alice_rks
            .with_unlocked_signing_key(
                &SecretText::new(&alice.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |rsk| {
                    Ok(sign_workspace_authority_statement(
                        UnsignedWorkspaceAuthorityStatement {
                            workspace_id: ws_id.clone(),
                            authority_seq: 2,
                            prev_hash: h1,
                            genesis_wk_version: 3,
                            issued_at: now_ts + 1,
                            signer_user_id: alice.user_id.clone(),
                            members: members2.clone(),
                        },
                        rsk,
                    )?)
                },
            )
            .unwrap();
        let _ = api
            .append_workspace_authority(
                &sess.access_token,
                Some(&step.step_up_token),
                &WorkspaceId::new(&ws_id).unwrap(),
                &veil_cli::WorkspaceAuthorityStatementInputDto::from_statement(&auth2),
            )
            .await
            .unwrap();

        let h2 = hash_workspace_authority_statement(&auth2).unwrap();
        let mut members3 = members2;
        members3.push(WorkspaceAuthorityMember {
            user_id: carol.user_id.clone(),
            role: WorkspaceAuthorityRole::Viewer,
            member_root_pk: carol_pk,
        });
        members3.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
        let auth3 = alice_rks
            .with_unlocked_signing_key(
                &SecretText::new(&alice.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |rsk| {
                    Ok(sign_workspace_authority_statement(
                        UnsignedWorkspaceAuthorityStatement {
                            workspace_id: ws_id.clone(),
                            authority_seq: 3,
                            prev_hash: h2,
                            genesis_wk_version: 3,
                            issued_at: now_ts + 2,
                            signer_user_id: alice.user_id.clone(),
                            members: members3,
                        },
                        rsk,
                    )?)
                },
            )
            .unwrap();
        let _ = api
            .append_workspace_authority(
                &sess.access_token,
                Some(&step.step_up_token),
                &WorkspaceId::new(&ws_id).unwrap(),
                &veil_cli::WorkspaceAuthorityStatementInputDto::from_statement(&auth3),
            )
            .await
            .unwrap();
        dpop.purge_now();
    }

    // Active write is blocked in pre-commitment migration window until rotate-wkek runs!
    assert!(
        h.encrypt_doc(&alice, &ws_id, "pre_commit.txt", b"blocked")
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );

    // Rotate WKEK 2 -> 3 to establish WkekEpochCommitment[3] (prev_commitment_hash == [0;32]) and check v2 state pin
    h.advance_totp();
    let r2_t = h.totp_code(&alice.totp_secret);
    let mut r2_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &r2_t]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut r2_in,
        )
        .await
        .unwrap();

    let st = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st["genesis_wk_version"], json!(3));
    assert_eq!(st["authority_seq"], json!(3));
    assert_eq!(st["wk_version"], json!(3));
    assert_eq!(st["wkek_commitment_verified"], json!(true));

    // Legacy workspace role route is now locked out with 409 SIGNED_AUTHORITY_REQUIRED!
    let store = SessionStore::new(alice.config_dir.clone());
    let sess = store.load_for_server(&h.proxy_url).unwrap();
    let mut api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let ks = EncryptedDeviceKeystore::load(
        &store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let reg = PurgeRegistry::new();
    let dpop = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), dpop.clone());
    h.advance_totp();
    let st_t = h.totp_code(&alice.totp_secret);
    let step = api
        .totp_verify(&sess.access_token, &SecretText::new(&st_t))
        .await
        .unwrap();
    let e_lock = api
        .assign_workspace_role(
            &sess.access_token,
            Some(&step.step_up_token),
            &WorkspaceId::new(&ws_id).unwrap(),
            &UserId::new(&bob.user_id).unwrap(),
            "admin",
        )
        .await
        .unwrap_err();
    dpop.purge_now();
    assert_eq!(e_lock.http_status(), Some(409));
    assert!(e_lock.has_error_code(ERR_SIGNED_AUTHORITY_REQUIRED));

    // Part 2: Phase 3 global lockout (`require_signed_rosters = true`) rejects unsigned workspace role routes globally!
    let h_p3 = IdentityHarness::start_with_opts(true).await;
    let p3_alice = h_p3
        .bootstrap_admin_actor("alice_p3_406", "dev_alice_p3")
        .await;
    let p3_bob = h_p3.create_actor("bob_p3_406", "dev_bob_p3", false).await;
    let p3_store = SessionStore::new(p3_alice.config_dir.clone());
    let p3_sess = p3_store.load_for_server(&h_p3.proxy_url).unwrap();
    let mut p3_api = VeilApiClient::new(&h_p3.server_url)
        .unwrap()
        .with_clock(h_p3.cli_clock());
    let p3_ks = EncryptedDeviceKeystore::load(
        &p3_store.device_keystore_path(&DeviceId::new(&p3_alice.device_id).unwrap()),
    )
    .unwrap();
    let p3_dpop = reg.register_secret(
        p3_ks
            .unlock(&SecretText::new(&p3_alice.dev_passphrase), &reg)
            .unwrap(),
    );
    p3_api.set_dpop_signer(DeviceId::new(&p3_alice.device_id).unwrap(), p3_dpop.clone());
    h_p3.advance_totp();
    let p3_t = h_p3.totp_code(&p3_alice.totp_secret);
    let p3_step = p3_api
        .totp_verify(&p3_sess.access_token, &SecretText::new(&p3_t))
        .await
        .unwrap();
    let e_p3 = p3_api
        .assign_workspace_role(
            &p3_sess.access_token,
            Some(&p3_step.step_up_token),
            &WorkspaceId::new("ws_unbootstrapped_p3").unwrap(),
            &UserId::new(&p3_bob.user_id).unwrap(),
            "editor",
        )
        .await
        .unwrap_err();
    p3_dpop.purge_now();
    assert_eq!(e_p3.http_status(), Some(409));
    assert!(e_p3.has_error_code(ERR_SIGNED_AUTHORITY_REQUIRED));
}

#[tokio::test]
async fn t4_13_cli_envelope_scope_identity_root_transfer_and_cross_scope_reject() {
    let h = IdentityHarness::start().await;
    let alice = h.create_actor("alice_t4_13", "dev_a413_1", true).await;

    // Pair & approve Device B (PQ) and Device C (pending, to be approved by Device B after RSK_u transfer!)
    let dev_b_pass = "DevPass-A413-B!";
    let (dev_b_cfg, _) = h
        .pair_and_approve_second_device(&alice, "dev_a413_2", dev_b_pass)
        .await;
    let (_dev_c_cfg, pair_c) = h
        .pair_init_second_device(&alice, "dev_a413_3", "DevPass-A413-C!")
        .await;
    let sas_c = pair_c["pairing_sas"].as_str().unwrap().to_owned();

    // Ephemeral hybrid transfer keypair for Device B (`EnvelopeScope::IdentityRoot` id == 3)
    let store_a = SessionStore::new(alice.config_dir.clone());
    let store_b = SessionStore::new(dev_b_cfg.clone());
    let uid = UserId::new(&alice.user_id).unwrap();
    let reg = PurgeRegistry::new();

    let transfer_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let transfer_pk = transfer_kp.public_key();

    // 1. Wrap Alice's RSK_u seed under EnvelopeScope::IdentityRoot (id == 3) to Device B!
    assert_eq!(EnvelopeScope::IdentityRoot.id(), 3);
    let aad = format!(
        "veil:identity-root-transfer:v1:{}:dev_a413_2",
        alice.user_id
    );
    let root_ks_a = EncryptedAccountRootKeystore::load(&store_a.root_keystore_path(&uid)).unwrap();
    let wrapped_rsk = root_ks_a
        .with_unlocked_signing_key(
            &SecretText::new(&alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |rsk| {
                let env = wrap_key_hybrid_with_options(
                    rsk.seed_buffer(),
                    transfer_pk,
                    WrapOptions {
                        algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
                        scope: EnvelopeScope::IdentityRoot,
                        key_version: 1,
                        aad: aad.as_bytes(),
                        lock_policy: Some(MemoryLockPolicy::BestEffort),
                    },
                )?;
                Ok(env)
            },
        )
        .unwrap();

    // 2. Cross-scope tampering checks:
    //    (a) Mutating scope to Workspace or File fails AEAD auth
    for bad_scope in [EnvelopeScope::Workspace, EnvelopeScope::File] {
        let mut tampered = wrapped_rsk.clone();
        tampered.scope = bad_scope;
        let res = unwrap_key_hybrid_with_policy(
            &tampered,
            &transfer_kp,
            aad.as_bytes(),
            MemoryLockPolicy::BestEffort,
        );
        assert!(matches!(res, Err(CryptoError::AuthenticationFailed)));
    }
    //    (b) Passing an IdentityRoot envelope into WorkspaceKeyEnvelope or FileKeyEnvelope fails validation
    let fake_ws_env = WorkspaceKeyEnvelope {
        format_version: KEY_ENVELOPE_VERSION,
        workspace_id: "ws_cross_scope".to_owned(),
        recipient_device_id: "dev_a413_2".to_owned(),
        workspace_key_version: 1,
        wrapped_key: wrapped_rsk.clone(),
    };
    let ws_wrap_err = fake_ws_env.unwrap_hybrid(
        &transfer_kp,
        "ws_cross_scope",
        "dev_a413_2",
        MemoryLockPolicy::BestEffort,
    );
    assert!(matches!(
        ws_wrap_err,
        Err(CryptoError::EnvelopeValidationFailed(_))
    ));
    let fake_file_env = FileKeyEnvelope {
        format_version: KEY_ENVELOPE_VERSION,
        workspace_id: "ws_cross_scope".to_owned(),
        resource_id: "res_cross_scope".to_owned(),
        recipient_device_id: "dev_a413_2".to_owned(),
        file_key_version: 1,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        wrapped_key: wrapped_rsk.clone(),
    };
    let file_wrap_err = fake_file_env.unwrap_hybrid(
        &transfer_kp,
        "ws_cross_scope",
        "res_cross_scope",
        "dev_a413_2",
        MemoryLockPolicy::BestEffort,
    );
    assert!(matches!(
        file_wrap_err,
        Err(CryptoError::EnvelopeValidationFailed(_))
    ));

    // 3. Device B unwraps RSK_u, seals its own 0o600 local root keystore, and approves Device C (`roster_seq == 3`)!
    let recovered_seed = unwrap_key_hybrid_with_policy(
        &wrapped_rsk,
        &transfer_kp,
        aad.as_bytes(),
        MemoryLockPolicy::BestEffort,
    )
    .unwrap();

    let recovered_rsk = Ed25519SigningKey::from_secret_buffer(recovered_seed).unwrap();
    assert_eq!(
        BASE64_STANDARD.encode(recovered_rsk.verifying_key().unwrap().as_bytes()),
        alice.root_pk_b64.clone().unwrap()
    );

    let dev_b_root_pass = "RootPass-DeviceB-Transferred-413!";
    let ks_b = EncryptedAccountRootKeystore::seal_from_signing_key(
        &uid,
        &recovered_rsk,
        &SecretText::new(dev_b_root_pass),
        h.fast_kdf,
        MemoryLockPolicy::BestEffort,
        &reg,
    )
    .unwrap();
    let ks_b_path = store_b.root_keystore_path(&uid);
    ks_b.save(&ks_b_path).unwrap();
    #[cfg(unix)]
    assert_mode_0o600(&ks_b_path);

    // Device B approves Device C via live CLI `pair-approve` -> server accepts DeviceRosterStatement[1, 3]!
    h.advance_totp();
    let app_t = h.totp_code(&alice.totp_secret);
    let mut app_in = ScriptedSecretInput::from_stdin_lines([&app_t, dev_b_pass, dev_b_root_pass]);
    let app_c = h
        .run_cli(
            &dev_b_cfg,
            &[
                "--json",
                "device",
                "pair-approve",
                "--device-id",
                "dev_a413_3",
                "--sas",
                &sas_c,
                "--caller-device-id",
                "dev_a413_2",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut app_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(app_c["roster_seq"], json!(3));
    assert!(
        app_c["activated_device_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "dev_a413_3")
    );
}
