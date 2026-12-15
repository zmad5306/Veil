//! Story `#184` (ADR-005) End-to-End CLI & Adversarial MITM Security Test Suite.
//!
//! Exercises the real in-process `veil-server` (`enforce_dpop: true`) + real blind storage
//! (`NextcloudSyncBackend`) + an in-process Axum MITM proxy with atomic request counters
//! (`post_envelopes_count`, `post_rotate_count`, `post_share_count`, `post_roster_count`)
//! proving that EVERY forged/tampered/rolled-back/stripped/revoked-signer attack fails
//! closed strictly BEFORE any envelope wrap, ciphertext upload, or state mutation.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::BTreeMap;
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
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, CliError, ERR_DEVICE_PAIRING_SAS_MISMATCH, ERR_DEVICE_ROSTER_EQUIVOCATION,
    ERR_DEVICE_ROSTER_ROLLBACK, ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH,
    ERR_PQ_HYBRID_KEM_REQUIRED, ERR_WKEK_COMMITMENT_INVALID,
    ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED, ERR_WORKSPACE_AUTHORITY_INVALID,
    EncryptedDeviceKeystore, IdentityPinStore, RecipientDevicePublicKey, ScriptedSecretInput,
    SessionStore, WORKSPACE_MANIFEST_RESOURCE_ID, WORKSPACE_STATE_VERSION_V1,
    WORKSPACE_STATE_VERSION_V2, WorkspaceStateStore, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, UserId, WorkspaceId};
use veil_crypto::{CipherSuite, KdfParams, MemoryLockPolicy, generate_symmetric_key};
use veil_server::{
    AppState, Argon2Config, Clock as _, InMemoryAuditStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryPolicyStore, SecretBytes32, ServerConfig, TestClock,
    build_router,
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
                "expected valid JSON on stdout, got error `{err}`.\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Programmable In-Process Axum MITM Proxy Harness
// ---------------------------------------------------------------------------

type ResponseMutator = Arc<dyn Fn(&str, &str, Value) -> Value + Send + Sync>;
type RequestInterceptor = Arc<dyn Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync>;

#[derive(Clone, Default)]
#[allow(clippy::struct_field_names)]
struct ProxyCounters {
    post_envelopes: Arc<AtomicUsize>,
    post_rotate: Arc<AtomicUsize>,
    post_share: Arc<AtomicUsize>,
    post_manifest_share: Arc<AtomicUsize>,
    post_roster: Arc<AtomicUsize>,
    post_authority: Arc<AtomicUsize>,
    post_legacy_device_revoke: Arc<AtomicUsize>,
}

impl ProxyCounters {
    fn reset(&self) {
        self.post_envelopes.store(0, Ordering::SeqCst);
        self.post_rotate.store(0, Ordering::SeqCst);
        self.post_share.store(0, Ordering::SeqCst);
        self.post_manifest_share.store(0, Ordering::SeqCst);
        self.post_roster.store(0, Ordering::SeqCst);
        self.post_authority.store(0, Ordering::SeqCst);
        self.post_legacy_device_revoke.store(0, Ordering::SeqCst);
    }

    fn envelopes(&self) -> usize {
        self.post_envelopes.load(Ordering::SeqCst)
    }

    fn rotate(&self) -> usize {
        self.post_rotate.load(Ordering::SeqCst)
    }

    fn share(&self) -> usize {
        self.post_share.load(Ordering::SeqCst)
    }

    fn manifest_share(&self) -> usize {
        self.post_manifest_share.load(Ordering::SeqCst)
    }

    fn roster(&self) -> usize {
        self.post_roster.load(Ordering::SeqCst)
    }

    fn authority(&self) -> usize {
        self.post_authority.load(Ordering::SeqCst)
    }

    fn legacy_device_revoke(&self) -> usize {
        self.post_legacy_device_revoke.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct MitmProxyState {
    upstream_base_url: String,
    http: reqwest::Client,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    interceptor: Arc<Mutex<Option<RequestInterceptor>>>,
    captured_requests: Arc<Mutex<Vec<(String, String, Value)>>>,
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
        } else if path_only == "/v1/keys/rotate" {
            state.counters.post_rotate.fetch_add(1, Ordering::SeqCst);
        } else if path_only.ends_with("/share") {
            state.counters.post_share.fetch_add(1, Ordering::SeqCst);
            if path_only.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/share")) {
                state
                    .counters
                    .post_manifest_share
                    .fetch_add(1, Ordering::SeqCst);
            }
        } else if path_only == "/v1/identity/roster" {
            state.counters.post_roster.fetch_add(1, Ordering::SeqCst);
        } else if path_only.ends_with("/authority") {
            state.counters.post_authority.fetch_add(1, Ordering::SeqCst);
        } else if path_only.starts_with("/v1/devices/") && path_only.ends_with("/revoke") {
            state
                .counters
                .post_legacy_device_revoke
                .fetch_add(1, Ordering::SeqCst);
        }
    }

    let interceptor_opt = state.interceptor.lock().unwrap().clone();
    if let Some(interceptor) = interceptor_opt
        && let Some((override_status, override_json)) = interceptor(method.as_str(), &path_only)
    {
        let body = serde_json::to_vec(&override_json).unwrap();
        return Response::builder()
            .status(override_status)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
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
    if method == axum::http::Method::POST
        && (path_only == "/v1/keys/rotate" || path_only.ends_with("/authority"))
        && let Ok(parsed_req) = serde_json::from_slice::<Value>(&body_bytes)
    {
        state.captured_requests.lock().unwrap().push((
            method.as_str().to_owned(),
            path_only.clone(),
            parsed_req,
        ));
    }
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
    let resp_bytes = upstream_resp.bytes().await.unwrap().to_vec();

    let mut final_bytes = resp_bytes;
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

struct Story184Harness {
    server_url: String,
    proxy_url: String,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    interceptor: Arc<Mutex<Option<RequestInterceptor>>>,
    captured_requests: Arc<Mutex<Vec<(String, String, Value)>>>,
    sync_root: TempDir,
    work_dir: TempDir,
    clock: Arc<TestClock>,
    fast_kdf: KdfParams,
}

impl Story184Harness {
    async fn start() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5c".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.totp_encryption_key = SecretBytes32::new([0x5c; 32]);
        cfg.using_dev_totp_key = false;
        cfg.admin_bootstrap_token = Some(veil_server::SecretString::new(
            "story-184-admin-bootstrap-token-32b".to_owned(),
        ));
        cfg.access_token_ttl_secs = 3600;
        cfg.refresh_token_ttl_secs = 7200;
        cfg.step_up_ttl_secs = 600;
        cfg.capability_claim_ttl_secs = 120;
        cfg.totp_max_attempts = 20;
        cfg.totp_rate_limit_window_secs = 180;
        cfg.require_device_pop = true;
        cfg.require_pq_hybrid_kem = false;

        let state = AppState::with_stores(
            Arc::new(cfg),
            identity_store,
            policy_store,
            key_vault,
            audit_store,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let app = build_router(state);

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let server_url = format!("http://{addr}");

        let counters = ProxyCounters::default();
        let mutator: Arc<Mutex<Option<ResponseMutator>>> = Arc::new(Mutex::new(None));
        let interceptor: Arc<Mutex<Option<RequestInterceptor>>> = Arc::new(Mutex::new(None));
        let captured_requests: Arc<Mutex<Vec<(String, String, Value)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let proxy_state = MitmProxyState {
            upstream_base_url: server_url.clone(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            counters: counters.clone(),
            mutator: mutator.clone(),
            interceptor: interceptor.clone(),
            captured_requests: captured_requests.clone(),
        };
        let proxy_app = Router::new()
            .fallback(mitm_proxy_handler)
            .with_state(proxy_state);
        let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let proxy_addr: SocketAddr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app).await;
        });
        let proxy_url = format!("http://{proxy_addr}");

        Self {
            server_url,
            proxy_url,
            counters,
            mutator,
            interceptor,
            captured_requests,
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

    fn set_interceptor<F>(&self, f: F)
    where
        F: Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync + 'static,
    {
        *self.interceptor.lock().unwrap() = Some(Arc::new(f));
    }

    fn clear_interceptor(&self) {
        *self.interceptor.lock().unwrap() = None;
    }

    fn clear_captured_requests(&self) {
        self.captured_requests.lock().unwrap().clear();
    }

    fn captured_requests(&self) -> Vec<(String, String, Value)> {
        self.captured_requests.lock().unwrap().clone()
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
    }

    fn generate_totp_code(&self, secret_base32: &str) -> String {
        let bytes = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(Algorithm::SHA1, 6, 1, 30, bytes, None, String::new());
        let ts = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(ts)
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        extra_args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CliRunOutput, CliError> {
        self.run_cli_against(&self.proxy_url, config_dir, extra_args, input)
            .await
    }

    async fn run_cli_against(
        &self,
        base_url: &str,
        config_dir: &Path,
        extra_args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CliRunOutput, CliError> {
        let mut argv = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            base_url.to_owned(),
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
        let res = run_cli_with_io_and_clock(
            cli,
            self.fast_kdf,
            self.cli_clock(),
            input,
            &mut stdout,
            &mut stderr,
        )
        .await;
        match res {
            Ok(()) => Ok(CliRunOutput {
                stdout: String::from_utf8(stdout).unwrap(),
                stderr: String::from_utf8(stderr).unwrap(),
            }),
            Err(err) => Err(err),
        }
    }

    async fn create_actor(
        &self,
        username: &str,
        device_id: &str,
        init_identity: bool,
    ) -> TestActor {
        self.create_actor_opts(username, device_id, init_identity, false)
            .await
    }

    async fn create_actor_opts(
        &self,
        username: &str,
        device_id: &str,
        init_identity: bool,
        classical_only: bool,
    ) -> TestActor {
        let config_dir = self
            .work_dir
            .path()
            .join(format!("cfg_{username}_{device_id}"));
        let password = format!("Pw-{username}-Strong!2026");
        let dev_passphrase = format!("DevPass-{username}-{device_id}-2026");
        let root_passphrase = format!("RootPass-{username}-2026");

        // 1. Register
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

        // 2. Login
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

        // 3. TOTP enroll + confirm
        let mut totp_enr_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let totp_enr = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
                &mut totp_enr_in,
            )
            .await
            .unwrap()
            .json();
        let totp_secret = totp_enr["secret_base32"].as_str().unwrap().to_owned();
        self.advance_totp_window();
        let confirm_code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([&confirm_code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await
            .unwrap();

        // 4. Device enroll
        self.advance_totp_window();
        let enroll_totp = self.generate_totp_code(&totp_secret);
        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([&dev_passphrase, &enroll_totp]);
        let mut enroll_args = vec![
            "--json",
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if classical_only {
            enroll_args.push("--classical-only");
        }
        let _ = self
            .run_cli(&config_dir, &enroll_args, &mut enroll_in)
            .await
            .unwrap();

        // 5. Optional `veil identity init`
        let (root_pk_b64, root_fp, identity_sas, recovery_key_bech32m) = if init_identity {
            self.advance_totp_window();
            let id_totp = self.generate_totp_code(&totp_secret);
            let mut id_in = ScriptedSecretInput::from_stdin_lines([
                &id_totp,
                &dev_passphrase,
                &root_passphrase,
            ]);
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

    async fn create_signed_workspace(
        &self,
        owner: &TestActor,
        name: &str,
        require_pq: bool,
    ) -> String {
        self.advance_totp_window();
        let totp = self.generate_totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            &totp,
            &owner.dev_passphrase,
            &owner.root_passphrase,
        ]);
        let mut args = vec![
            "--json",
            "workspace",
            "create",
            "--name",
            name,
            "--passphrase-stdin",
            "--root-passphrase-stdin",
            "--totp-stdin",
        ];
        if require_pq {
            args.push("--require-pq");
        }
        let ws_json = self
            .run_cli(&owner.config_dir, &args, &mut inp)
            .await
            .unwrap()
            .json();
        ws_json["workspace_id"].as_str().unwrap().to_owned()
    }

    async fn pin_peer_offline(&self, pinner: &TestActor, peer: &TestActor) {
        let mut empty = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
        let pin_json = self
            .run_cli(
                &pinner.config_dir,
                &[
                    "--json",
                    "identity",
                    "pin",
                    "--user-id",
                    &peer.user_id,
                    "--root-fingerprint",
                    peer.root_fp.as_deref().unwrap(),
                    "--root-public-key-b64",
                    peer.root_pk_b64.as_deref().unwrap(),
                ],
                &mut empty,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(pin_json["trust_level"], "explicit_verified");
    }

    async fn add_signed_member(
        &self,
        owner: &TestActor,
        workspace_id: &str,
        target: &TestActor,
        role: &str,
    ) {
        self.advance_totp_window();
        let totp = self.generate_totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            &owner.dev_passphrase,
            &totp,
            &owner.root_passphrase,
        ]);
        let _ = self
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    workspace_id,
                    "--user-id",
                    &target.user_id,
                    "--role",
                    role,
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap();
    }

    async fn pair_init_on_separate_device(
        &self,
        actor: &TestActor,
        new_device_id: &str,
        new_dev_pass: &str,
    ) -> (PathBuf, String, Value) {
        let dev2_cfg = self
            .work_dir
            .path()
            .join(format!("cfg_{}_{new_device_id}", actor.username));
        self.advance_totp_window();
        let login_totp = self.generate_totp_code(&actor.totp_secret);
        let mut login_in = ScriptedSecretInput::from_stdin_lines([&actor.password, &login_totp]);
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
                &mut login_in,
            )
            .await
            .unwrap();

        self.advance_totp_window();
        let pair_totp = self.generate_totp_code(&actor.totp_secret);
        let mut init_in = ScriptedSecretInput::from_stdin_lines([new_dev_pass, &pair_totp]);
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
                &mut init_in,
            )
            .await
            .unwrap()
            .json();
        let sas = pair_json["pairing_sas"].as_str().unwrap().to_owned();
        (dev2_cfg, sas, pair_json)
    }

    async fn pair_and_approve_second_device(
        &self,
        actor: &TestActor,
        new_device_id: &str,
        new_dev_pass: &str,
    ) -> (PathBuf, Value) {
        let (dev2_cfg, sas, pair_init_json) = self
            .pair_init_on_separate_device(actor, new_device_id, new_dev_pass)
            .await;
        assert_eq!(pair_init_json["status"], "pending_approval");

        self.advance_totp_window();
        let app_totp = self.generate_totp_code(&actor.totp_secret);
        let mut app_in = ScriptedSecretInput::from_stdin_lines([
            &app_totp,
            &actor.dev_passphrase,
            &actor.root_passphrase,
        ]);
        let approve_json = self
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
                &mut app_in,
            )
            .await
            .unwrap()
            .json();
        (dev2_cfg, approve_json)
    }

    async fn revoke_device_via_signed_roster(&self, actor: &TestActor, revoke_dev_id: &str) {
        let store = SessionStore::new(actor.config_dir.clone());
        let sess = store.load_for_server(&self.proxy_url).unwrap();
        let mut api = veil_cli::VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock());
        let ks = EncryptedDeviceKeystore::load(
            &store.device_keystore_path(&DeviceId::new(&actor.device_id).unwrap()),
        )
        .unwrap();
        let reg = veil_crypto::PurgeRegistry::new();
        let dpop = reg.register_secret(
            ks.unlock(&veil_cli::SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(DeviceId::new(&actor.device_id).unwrap(), dpop.clone());
        let devices = api.list_all_devices(&sess.access_token).await.unwrap();
        let prev_stmt = devices.roster_statement.unwrap().to_statement().unwrap();
        let prev_hash = veil_crypto::hash_device_roster_statement(&prev_stmt).unwrap();
        let now_ts = self.clock.now().timestamp();
        let mut next_entries = prev_stmt.entries.clone();
        for entry in &mut next_entries {
            if entry.device_id == revoke_dev_id {
                entry.status = veil_crypto::RosterDeviceStatus::Revoked;
                entry.revoked_at = Some(now_ts.max(entry.enrolled_at));
            }
        }
        let root_ks = veil_cli::EncryptedAccountRootKeystore::load(
            &store.root_keystore_path(&UserId::new(&actor.user_id).unwrap()),
        )
        .unwrap();
        let rev_stmt = root_ks
            .with_unlocked_signing_key(
                &veil_cli::SecretText::new(&actor.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |rsk| {
                    Ok(veil_crypto::sign_device_roster_statement(
                        veil_crypto::UnsignedDeviceRosterStatement {
                            user_id: actor.user_id.clone(),
                            root_generation: 1,
                            roster_seq: prev_stmt.roster_seq + 1,
                            prev_hash,
                            issued_at: now_ts,
                            entries: next_entries,
                        },
                        rsk,
                    )?)
                },
            )
            .unwrap();
        self.advance_totp_window();
        let rev_step_code = self.generate_totp_code(&actor.totp_secret);
        let step_resp = api
            .totp_verify(
                &sess.access_token,
                &veil_cli::SecretText::new(&rev_step_code),
            )
            .await
            .unwrap();
        let _ = api
            .append_device_roster(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &veil_cli::DeviceRosterStatementInputDto::from_statement(&rev_stmt),
            )
            .await
            .unwrap();
        dpop.purge_now();
    }

    async fn bootstrap_admin_actor(&self, username: &str, device_id: &str) -> TestActor {
        let http = reqwest::Client::new();
        let password = format!("Pw-{username}-Admin!2026");
        let resp = http
            .post(format!("{}/v1/admin/bootstrap", self.server_url))
            .header(
                veil_server::BOOTSTRAP_TOKEN_HEADER,
                "story-184-admin-bootstrap-token-32b",
            )
            .json(&serde_json::json!({
                "username": username,
                "password": password,
            }))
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

        let mut totp_enr_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let totp_enr = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
                &mut totp_enr_in,
            )
            .await
            .unwrap()
            .json();
        let totp_secret = totp_enr["secret_base32"].as_str().unwrap().to_owned();
        self.advance_totp_window();
        let confirm_code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([&confirm_code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await
            .unwrap();

        self.advance_totp_window();
        let enroll_totp = self.generate_totp_code(&totp_secret);
        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([&dev_passphrase, &enroll_totp]);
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
                &mut enroll_in,
            )
            .await
            .unwrap();

        self.advance_totp_window();
        let id_totp = self.generate_totp_code(&totp_secret);
        let mut id_in =
            ScriptedSecretInput::from_stdin_lines([&id_totp, &dev_passphrase, &root_passphrase]);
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

    fn count_workspace_blobs(&self, workspace_id: &str) -> usize {
        let ws_dir = self.sync_root.path().join("Veil").join(workspace_id);
        let Ok(entries) = fs::read_dir(ws_dir) else {
            return 0;
        };
        entries
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .count()
    }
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

// ---------------------------------------------------------------------------
// 14 Comprehensive E2E & Adversarial Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t01_full_signed_identity_pairing_authority_wkek_and_documents_lifecycle() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t01", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t01", "dev_bob_1", true).await;

    // 1. `veil identity show` requires zero prompts and reports verified roster_seq == 1.
    let mut empty = ScriptedSecretInput::from_stdin_lines::<[&str; 0], &str>([]);
    let show_out = h
        .run_cli(
            &alice.config_dir,
            &["--json", "identity", "show"],
            &mut empty,
        )
        .await
        .unwrap();
    assert!(!show_out.stdout.contains("veilrec1"));
    assert!(!show_out.stdout.contains(&alice.root_passphrase));
    let show_json = show_out.json();
    assert_eq!(show_json["root_generation"], 1);
    assert_eq!(show_json["roster_seq"], 1);
    assert_eq!(show_json["local_root_keystore_present"], true);
    assert_eq!(
        show_json["identity_sas"].as_str(),
        alice.identity_sas.as_deref()
    );

    // 2. Pair a second device for Alice on a separate config dir (`pair-init` -> `pending_approval` -> `pair-approve` -> `active`).
    let (_alice_dev2_cfg, approve_json) = h
        .pair_and_approve_second_device(&alice, "dev_alice_2", "Dev2Pass-Alice!")
        .await;
    assert_eq!(approve_json["roster_seq"], 2);
    assert_eq!(approve_json["approved_device_id"], "dev_alice_2");

    // 3. Create signed workspace (genesis authority_seq=1 + WkekEpochCommitment[1]).
    let ws_id = h
        .create_signed_workspace(&alice, "Signed Board Room", true)
        .await;

    // 4. Pin Bob out-of-band and add Bob as editor (`authority_seq=2`).
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    // 5. Bob runs `workspace status` and sees verified `authority_seq == 2` and `wkek_commitment_verified == true`.
    h.advance_totp_window();
    let st_totp = h.generate_totp_code(&bob.totp_secret);
    let mut st_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &st_totp]);
    let status_json = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut st_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(status_json["authority_seq"], 2);
    assert_eq!(status_json["wkek_commitment_verified"], true);
    assert_eq!(status_json["wkek_wrap_posture"], "strict_pq_hybrid");

    // 6. Bob encrypts a team-pool doc; Alice opens it; Alice rotates WKEK removing Bob (`wk_version=2, authority_seq=3`).
    let doc_path = h.work_dir.path().join("plan.txt");
    fs::write(&doc_path, b"signed-workspace-secret-payload").unwrap();
    h.advance_totp_window();
    let enc_totp = h.generate_totp_code(&bob.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &enc_totp]);
    let enc_json = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/plan.txt",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap()
        .json();
    let res_id = enc_json["resource_id"].as_str().unwrap().to_owned();

    // Rotate WKEK removing Bob.
    h.advance_totp_window();
    let rot_totp = h.generate_totp_code(&alice.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([
        &alice.dev_passphrase,
        &rot_totp,
        &alice.root_passphrase,
    ]);
    let rot_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--remove-member",
                &bob.user_id,
                "--require-pq",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_json["new_wk_version"], 2);

    // Alice still opens historical doc via `key_chain` AND `status` reports `authority_seq == 3`.
    let out_path = h.work_dir.path().join("plan_opened.txt");
    h.advance_totp_window();
    let open_totp = h.generate_totp_code(&alice.totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &open_totp]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--output",
                out_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read(&out_path).unwrap(),
        b"signed-workspace-secret-payload"
    );
}

#[tokio::test]
async fn t02_mitm_device_key_substitution_and_unauthorized_device_injection_blocked() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t02", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t02", "dev_bob_1", true).await;

    let ws_id = h
        .create_signed_workspace(&alice, "MITM Roster Test", false)
        .await;
    h.pin_peer_offline(&alice, &bob).await;

    // Add Bob to workspace authority first so Alice can query Bob's directory keys.
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    // Attack A: MITM substitutes Bob's X25519 public key in GET /v1/users/{bob}/devices/public-keys.
    let attacker_x25519 = BASE64_STANDARD.encode([0x42u8; 32]);
    let bob_uid_for_closure = bob.user_id.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET"
            && path.contains(&bob_uid_for_closure)
            && path.ends_with("/public-keys")
            && let Some(arr) = json.get_mut("devices").and_then(Value::as_array_mut)
            && let Some(first) = arr.first_mut()
        {
            first["public_key_b64"] = Value::String(attacker_x25519.clone());
        }
        json
    });

    h.counters.reset();
    let doc_path = h.work_dir.path().join("restricted_t02.txt");
    fs::write(&doc_path, b"do-not-encrypt-to-mitm").unwrap();
    h.advance_totp_window();
    let totp1 = h.generate_totp_code(&alice.totp_secret);
    let mut in1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &totp1]);
    let err_sub = h
        .run_cli(
            &alice.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/secret.txt",
                "--restricted",
                "--recipient-user",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in1,
        )
        .await
        .unwrap_err();
    assert!(
        err_sub.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED),
        "expected DEVICE_ROSTER_UNVERIFIED on key substitution, got {err_sub:?}"
    );
    assert_eq!(h.counters.envelopes(), 0, "zero envelopes may be posted");

    // Attack B: MITM injects an unauthorized extra active device into Bob's directory list.
    let bob_uid_for_inj = bob.user_id.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET"
            && path.contains(&bob_uid_for_inj)
            && path.ends_with("/public-keys")
            && let Some(arr) = json.get_mut("devices").and_then(Value::as_array_mut)
            && let Some(cloned) = arr.first().cloned()
        {
            let mut evil = cloned;
            evil["device_id"] = Value::String("dev_evil_injected_99".to_owned());
            arr.push(evil);
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let totp2 = h.generate_totp_code(&alice.totp_secret);
    let mut in2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &totp2]);
    let err_inj = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in2,
        )
        .await
        .unwrap_err();
    assert!(
        err_inj.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED),
        "expected DEVICE_ROSTER_UNVERIFIED on device injection, got {err_inj:?}"
    );
    assert_eq!(h.counters.share(), 0, "zero shares may be posted");
    h.clear_mutator();
}

#[tokio::test]
async fn t03_mitm_device_roster_rollback_equivocation_and_anti_stripping_blocked() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t03", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t03", "dev_bob_1", true).await;

    // Bob pairs a second device on a separate config dir so Bob reaches roster_seq == 2.
    let (_bob_dev2_cfg, _) = h
        .pair_and_approve_second_device(&bob, "dev_bob_2", "BobDev2Pass!")
        .await;

    // Alice creates signed workspace & adds Bob (pinning Bob at roster_seq == 2!).
    let ws_id = h
        .create_signed_workspace(&alice, "Rollback Test", false)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    // Attack 1: Rollback Bob's roster to seq 1 ONLY.
    let bob_uid_rb = bob.user_id.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET"
            && path.contains(&bob_uid_rb)
            && path.ends_with("/public-keys")
            && let Some(arr) = json
                .get_mut("roster_statements")
                .and_then(Value::as_array_mut)
            && arr.len() >= 2
        {
            let first = arr[0].clone();
            *arr = vec![first.clone()];
            json["roster_statement"] = first;
        }
        json
    });
    h.counters.reset();
    h.advance_totp_window();
    let trb = h.generate_totp_code(&alice.totp_secret);
    let mut in_rb = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &trb]);
    let err_rb = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_rb,
        )
        .await
        .unwrap_err();
    assert!(
        err_rb.has_error_code(ERR_DEVICE_ROSTER_ROLLBACK),
        "expected DEVICE_ROSTER_ROLLBACK, got {err_rb:?}"
    );
    assert_eq!(h.counters.share(), 0);

    // Attack 2: Anti-stripping (server drops root_identity & roster_statements).
    let bob_uid_strip = bob.user_id.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path.contains(&bob_uid_strip) && path.ends_with("/public-keys") {
            if let Some(obj) = json.as_object_mut() {
                obj.remove("root_identity");
                obj.remove("roster_statement");
                obj.insert("roster_statements".to_owned(), Value::Array(Vec::new()));
            }
        }
        json
    });
    h.counters.reset();
    h.advance_totp_window();
    let tstr = h.generate_totp_code(&alice.totp_secret);
    let mut in_str = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &tstr]);
    let err_strip = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_str,
        )
        .await
        .unwrap_err();
    assert!(
        err_strip.has_error_code(ERR_IDENTITY_KEY_MISMATCH),
        "expected IDENTITY_KEY_MISMATCH on stripping, got {err_strip:?}"
    );
    assert_eq!(h.counters.share(), 0);

    // Attack 3: Equivocation (head roster_statement conflicts with roster_statements last entry).
    let bob_uid_eq = bob.user_id.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET"
            && path.contains(&bob_uid_eq)
            && path.ends_with("/public-keys")
            && let Some(arr) = json.get("roster_statements").and_then(Value::as_array)
            && arr.len() >= 2
        {
            json["roster_statement"] = arr[0].clone();
        }
        json
    });
    h.counters.reset();
    h.advance_totp_window();
    let teq = h.generate_totp_code(&alice.totp_secret);
    let mut in_eq = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &teq]);
    let err_eq = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_eq,
        )
        .await
        .unwrap_err();
    assert!(
        err_eq.has_error_code(ERR_DEVICE_ROSTER_EQUIVOCATION),
        "expected DEVICE_ROSTER_EQUIVOCATION, got {err_eq:?}"
    );
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();
}

#[tokio::test]
async fn t04_mitm_pairing_sas_tamper_rejected_before_root_passphrase_or_roster_post() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t04", "dev_alice_1", true).await;

    let (_dev2_cfg, honest_sas, _) = h
        .pair_init_on_separate_device(&alice, "dev_alice_2", "Dev2Pass!")
        .await;

    // MITM tampers dev_alice_2's X25519 key in GET /v1/devices.
    let mitm_x = BASE64_STANDARD.encode([0x99u8; 32]);
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == "/v1/devices" {
            if let Some(arr) = json.get_mut("devices").and_then(Value::as_array_mut) {
                for dev in arr {
                    if dev["device_id"] == "dev_alice_2" {
                        dev["public_key_b64"] = Value::String(mitm_x.clone());
                    }
                }
            }
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t2 = h.generate_totp_code(&alice.totp_secret);
    // Intentionally provide ONLY [totp, dev_passphrase] — NO root passphrase!
    // Proves SAS verification rejects MITM BEFORE prompting or unlocking RSK_u!
    let mut approve_in = ScriptedSecretInput::from_stdin_lines([&t2, &alice.dev_passphrase]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "device",
                "pair-approve",
                "--device-id",
                "dev_alice_2",
                "--sas",
                &honest_sas,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut approve_in,
        )
        .await
        .unwrap_err();
    assert!(
        err.has_error_code(ERR_DEVICE_PAIRING_SAS_MISMATCH),
        "expected DEVICE_PAIRING_SAS_MISMATCH, got {err:?}"
    );
    assert_eq!(h.counters.roster(), 0, "zero roster POSTs on SAS mismatch");
    h.clear_mutator();
}

#[tokio::test]
async fn t05_offline_recovery_key_single_device_loss_recovery_and_revocation() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t05", "dev_alice_lost", true).await;
    let ws_id = h
        .create_signed_workspace(&alice, "Recovery WS", false)
        .await;

    // Alice loses her laptop: fresh config_dir, logs in (with TOTP!), enrolls `dev_alice_new` (pending_approval).
    let fresh_cfg = h.work_dir.path().join("cfg_alice_recovered");
    h.advance_totp_window();
    let login_totp = h.generate_totp_code(&alice.totp_secret);
    let mut login_in = ScriptedSecretInput::from_stdin_lines([&alice.password, &login_totp]);
    let _ = h
        .run_cli(
            &fresh_cfg,
            &[
                "--json",
                "login",
                "--username",
                &alice.username,
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let enr_totp = h.generate_totp_code(&alice.totp_secret);
    let new_dev_pass = "RecoveredLaptopPass-2026!";
    let mut enr_in = ScriptedSecretInput::from_stdin_lines([new_dev_pass, &enr_totp]);
    let enr_json = h
        .run_cli(
            &fresh_cfg,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_alice_new",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enr_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(enr_json["status"], "pending_approval");

    // Self-service single-device-loss recovery via offline Bech32m Recovery Key!
    h.advance_totp_window();
    let rec_totp = h.generate_totp_code(&alice.totp_secret);
    let new_root_pass = "NewRootPassphrase-2026!";
    let mut rec_in = ScriptedSecretInput::from_stdin_lines([
        &rec_totp,
        new_dev_pass,
        alice.recovery_key_bech32m.as_deref().unwrap(),
        new_root_pass,
    ]);
    let rec_json = h
        .run_cli(
            &fresh_cfg,
            &[
                "--json",
                "identity",
                "recover",
                "--activate-device",
                "dev_alice_new",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rec_in,
        )
        .await
        .unwrap()
        .json();

    assert_eq!(
        rec_json["root_public_key_b64"].as_str(),
        alice.root_pk_b64.as_deref()
    );
    assert_eq!(rec_json["activated_device_id"], "dev_alice_new");
    assert_eq!(rec_json["roster_seq"], 2);
    let revoked_ids = rec_json["revoked_device_ids"].as_array().unwrap();
    assert!(revoked_ids.iter().any(|v| v == "dev_alice_lost"));
    let stale_ws = rec_json["affected_stale_workspace_ids"].as_array().unwrap();
    assert!(stale_ws.iter().any(|v| v == &ws_id));
}

#[tokio::test]
async fn t06_admin_break_glass_root_reset_peer_conflict_and_explicit_repin() {
    let h = Story184Harness::start().await;
    let admin_alice = h.bootstrap_admin_actor("alice_t06", "dev_alice_1").await;
    let bob = h.create_actor("bob_t06", "dev_bob_1", true).await;

    let ws_id = h
        .create_signed_workspace(&admin_alice, "BreakGlass WS", false)
        .await;
    h.pin_peer_offline(&admin_alice, &bob).await;
    h.add_signed_member(&admin_alice, &ws_id, &bob, "editor")
        .await;

    // Generate brand-new gen-2 root key for Bob and execute admin `POST /v1/identity/root/reset`.
    let bob_new_rsk =
        veil_crypto::Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let bob_new_rpk = bob_new_rsk.verifying_key().unwrap();
    let bob_new_rpk_b64 = BASE64_STANDARD.encode(bob_new_rpk.as_bytes());
    let bob_new_fp = veil_crypto::sha256_hex_lower(bob_new_rpk.as_bytes());

    // Obtain a fresh step-up token for admin_alice via CLI, then invoke admin_reset_identity_root.
    h.advance_totp_window();
    let step_code = h.generate_totp_code(&admin_alice.totp_secret);
    let mut step_in = ScriptedSecretInput::from_stdin_lines([&step_code]);
    let _ = h
        .run_cli(
            &admin_alice.config_dir,
            &["--json", "totp", "verify", "--code-stdin"],
            &mut step_in,
        )
        .await
        .unwrap();

    let admin_store = SessionStore::new(admin_alice.config_dir.clone());
    let admin_sess = admin_store.load_for_server(&h.proxy_url).unwrap();
    let mut admin_api = veil_cli::VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let admin_ks_path =
        admin_store.device_keystore_path(&DeviceId::new(&admin_alice.device_id).unwrap());
    let admin_ks = EncryptedDeviceKeystore::load(&admin_ks_path).unwrap();
    let admin_reg = veil_crypto::PurgeRegistry::new();
    let admin_kp = admin_ks
        .unlock(
            &veil_cli::SecretText::new(&admin_alice.dev_passphrase),
            &admin_reg,
        )
        .unwrap();
    let admin_dpop = admin_reg.register_secret(admin_kp);
    admin_api.set_dpop_signer(
        DeviceId::new(&admin_alice.device_id).unwrap(),
        admin_dpop.clone(),
    );
    let reset_resp = admin_api
        .admin_reset_identity_root(
            &admin_sess.access_token,
            admin_sess.step_up_token.as_ref(),
            &UserId::new(&bob.user_id).unwrap(),
            &bob_new_rpk_b64,
        )
        .await
        .unwrap();
    admin_dpop.purge_now();
    assert_eq!(reset_resp.root_identity.root_generation, 2);

    // Alice (still pinning Bob at gen 1) queries Bob's online identity -> wrong fingerprint MUST fail IDENTITY_KEY_MISMATCH!
    h.advance_totp_window();
    let pin_totp_bad = h.generate_totp_code(&admin_alice.totp_secret);
    let mut bad_pin_in =
        ScriptedSecretInput::from_stdin_lines([&pin_totp_bad, &admin_alice.dev_passphrase]);
    let bad_fp = "00".repeat(32);
    let err_bad = h
        .run_cli(
            &admin_alice.config_dir,
            &[
                "identity",
                "pin",
                "--user-id",
                &bob.user_id,
                "--workspace-id",
                &ws_id,
                "--root-fingerprint",
                &bad_fp,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bad_pin_in,
        )
        .await
        .unwrap_err();
    assert!(
        err_bad.has_error_code(ERR_IDENTITY_KEY_MISMATCH),
        "expected IDENTITY_KEY_MISMATCH, got {err_bad:?}"
    );

    // Alice explicitly re-pins Bob's new gen-2 root key after verifying `bob_new_fp` out-of-band!
    h.advance_totp_window();
    let pin_totp_ok = h.generate_totp_code(&admin_alice.totp_secret);
    let mut ok_pin_in =
        ScriptedSecretInput::from_stdin_lines([&pin_totp_ok, &admin_alice.dev_passphrase]);
    let ok_pin_json = h
        .run_cli(
            &admin_alice.config_dir,
            &[
                "--json",
                "identity",
                "pin",
                "--user-id",
                &bob.user_id,
                "--workspace-id",
                &ws_id,
                "--root-fingerprint",
                &bob_new_fp,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ok_pin_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(ok_pin_json["root_generation"], 2);
    assert_eq!(ok_pin_json["trust_level"], "explicit_verified");
    let pin_store = IdentityPinStore::from_session_store(&admin_store);
    let updated_pin = pin_store
        .get_pin(&h.proxy_url, &UserId::new(&bob.user_id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(updated_pin.root_generation, 2);
}

#[tokio::test]
async fn t07_mitm_forged_wkek_envelope_fails_hkdf_confirmation_before_write() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t07", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t07", "dev_bob_1", true).await;

    let ws_id = h
        .create_signed_workspace(&alice, "Forged WKEK WS", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    // Build a validly wrapped FORGED WKEK envelope addressed to Bob's real hybrid public key!
    let bob_store = SessionStore::new(bob.config_dir.clone());
    let bob_ks = EncryptedDeviceKeystore::load(
        &bob_store.device_keystore_path(&DeviceId::new(&bob.device_id).unwrap()),
    )
    .unwrap();
    let bob_pk = RecipientDevicePublicKey::from_keystore(&bob_ks).unwrap();
    let evil_wkek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let forged_env = veil_cli::envelope_codec::wrap_workspace_key_for_server(
        &evil_wkek,
        &ws_id,
        &bob.user_id,
        &bob.device_id,
        CipherSuite::Aes256Gcm,
        1,
        &bob_pk,
        true,
    )
    .unwrap();

    let ws_id_for_mitm = ws_id.clone();
    let bob_dev_for_mitm = bob.device_id.clone();
    let mitm_hits = Arc::new(AtomicUsize::new(0));
    let mitm_hits_clone = Arc::clone(&mitm_hits);
    h.set_mutator(move |method, path, mut json| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && json["resource_id"] == WORKSPACE_MANIFEST_RESOURCE_ID
            && json["workspace_id"] == ws_id_for_mitm
        {
            if let Some(envs) = json.get_mut("envelopes").and_then(Value::as_array_mut) {
                for env in envs {
                    if env["recipient_device_id"] == bob_dev_for_mitm {
                        mitm_hits_clone.fetch_add(1, Ordering::SeqCst);
                        env["ephemeral_public_key_b64"] =
                            Value::String(forged_env.ephemeral_public_key_b64.clone());
                        env["kem_ciphertext_b64"] = forged_env
                            .kem_ciphertext_b64
                            .clone()
                            .map_or(Value::Null, Value::String);
                        env["nonce_b64"] = Value::String(forged_env.nonce_b64.clone());
                        env["wrapped_key_ciphertext_b64"] =
                            Value::String(forged_env.wrapped_key_ciphertext_b64.clone());
                        env["integrity_tag_b64"] =
                            Value::String(forged_env.integrity_tag_b64.clone());
                        env["aad_context_b64"] = Value::String(forged_env.aad_context_b64.clone());
                    }
                }
            }
        }
        json
    });

    let blobs_before = h.count_workspace_blobs(&ws_id);
    h.counters.reset();
    let doc_path = h.work_dir.path().join("forged_upload.txt");
    fs::write(&doc_path, b"must-not-encrypt-under-forged-wkek").unwrap();
    h.advance_totp_window();
    let totp = h.generate_totp_code(&bob.totp_secret);
    let mut inp = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &totp]);
    let err = h
        .run_cli(
            &bob.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/forged.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap_err();
    assert!(
        mitm_hits.load(Ordering::SeqCst) >= 1,
        "MITM forged-envelope mutator must have fired"
    );
    assert!(
        err.has_error_code(ERR_WKEK_COMMITMENT_INVALID),
        "expected WKEK_COMMITMENT_INVALID on forged WKEK envelope, got {err:?}"
    );
    assert_eq!(h.counters.envelopes(), 0, "zero envelope POSTs allowed");
    assert_eq!(
        h.count_workspace_blobs(&ws_id),
        blobs_before,
        "zero ciphertext blobs may be uploaded on forged WKEK"
    );
    h.clear_mutator();
}

#[tokio::test]
async fn t08_mitm_active_epoch_revoked_signer_rejected_path_a() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t08", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t08", "dev_bob_1", true).await;

    // Pair dev_bob_2 for Bob on its own device config_dir so Bob can sign WKEK v2 with dev_bob_2 and then revoke dev_bob_2.
    let (bob_dev2_cfg, _) = h
        .pair_and_approve_second_device(&bob, "dev_bob_2", "BobDev2Pass!")
        .await;

    let ws_id = h
        .create_signed_workspace(&alice, "PathA Revoked Signer", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws_id, &bob, "admin").await;

    // Bob rotates WKEK to v2 using dev_bob_2.
    h.advance_totp_window();
    let t3 = h.generate_totp_code(&bob.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines(["BobDev2Pass!", &t3]);
    let _ = h
        .run_cli(
            &bob_dev2_cfg,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_bob_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap();

    // Bob revokes dev_bob_2 via signed DeviceRosterStatement[1, 3]!
    h.revoke_device_via_signed_roster(&bob, "dev_bob_2").await;

    // MITM lies and rewrites `wkek_epoch_status` from `"stale"` back to `"active"`!
    let path_a_mitm_hits = Arc::new(AtomicUsize::new(0));
    let path_a_hits_clone = Arc::clone(&path_a_mitm_hits);
    h.set_mutator(move |method, path, mut json| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && json["resource_id"] == WORKSPACE_MANIFEST_RESOURCE_ID
        {
            path_a_hits_clone.fetch_add(1, Ordering::SeqCst);
            json["wkek_epoch_status"] = Value::String("active".to_owned());
        }
        json
    });

    // Alice tries `veil encrypt` (Path A ActiveWrite) -> MUST FAIL CLOSED with WKEK_COMMITMENT_INVALID!
    let blobs_before = h.count_workspace_blobs(&ws_id);
    h.counters.reset();
    let doc_path = h.work_dir.path().join("path_a_reject.txt");
    fs::write(&doc_path, b"must-not-write-to-revoked-active-epoch").unwrap();
    h.advance_totp_window();
    let t_enc = h.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_enc]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/path_a.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap_err();
    assert!(
        path_a_mitm_hits.load(Ordering::SeqCst) >= 1,
        "MITM active-status mutator must have fired"
    );
    assert!(
        err.has_error_code(ERR_WKEK_COMMITMENT_INVALID),
        "expected Path A WKEK_COMMITMENT_INVALID when MITM claims active epoch signed by revoked device, got {err:?}"
    );
    assert_eq!(h.counters.envelopes(), 0);
    assert_eq!(h.count_workspace_blobs(&ws_id), blobs_before);
    h.clear_mutator();
}

#[tokio::test]
async fn t09_stale_epoch_revoked_signer_path_b_key_chain_and_confirmation_gate() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t09", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t09", "dev_bob_1", true).await;

    // Pair dev_bob_2 for Bob on its own device config_dir.
    let (bob_dev2_cfg, _) = h
        .pair_and_approve_second_device(&bob, "dev_bob_2", "BobDev2Pass!")
        .await;

    // Alice creates signed workspace (pinning highest_wk_version == 1) and adds Bob as admin.
    let ws_id = h
        .create_signed_workspace(&alice, "PathB Stale Recovery", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws_id, &bob, "admin").await;

    // Encrypt a document under v1 before Bob rotates to v2.
    let doc_path = h.work_dir.path().join("doc_v1.txt");
    fs::write(&doc_path, b"historical-v1-plaintext").unwrap();
    h.advance_totp_window();
    let t_enc = h.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_enc]);
    let enc_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/doc_v1.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap()
        .json();
    let res_id = enc_json["resource_id"].as_str().unwrap().to_owned();

    // Bob rotates WKEK to v2 using dev_bob_2, then revokes dev_bob_2 (making v2 `stale`!).
    h.advance_totp_window();
    let t3 = h.generate_totp_code(&bob.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines(["BobDev2Pass!", &t3]);
    let _ = h
        .run_cli(
            &bob_dev2_cfg,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_bob_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap();

    // Revoke dev_bob_2 via signed roster statement.
    h.revoke_device_via_signed_roster(&bob, "dev_bob_2").await;

    // 9a. Alice runs `veil workspace rotate-wkek` WITHOUT `--confirm-revoked-signer`:
    // MUST fail closed with WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED & zero POST /rotate!
    h.counters.reset();
    h.advance_totp_window();
    let t_unconf = h.generate_totp_code(&alice.totp_secret);
    let mut unconf_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_unconf]);
    let err_unconf = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut unconf_in,
        )
        .await
        .unwrap_err();
    assert!(
        err_unconf.has_error_code(ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED),
        "expected WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED, got {err_unconf:?}"
    );
    assert_eq!(h.counters.rotate(), 0);

    // 9b. Alice runs read-only `veil list` & `veil open` (Path B ReadOnlyUnwrap):
    // succeeds after verifying key_chain continuity back to pinned WKEK(1)!
    h.advance_totp_window();
    let t_open = h.generate_totp_code(&alice.totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_open]);
    let opened_path = h.work_dir.path().join("doc_v1_stale_read.txt");
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--output",
                opened_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap();
    assert_eq!(fs::read(&opened_path).unwrap(), b"historical-v1-plaintext");

    // 9c. Alice runs `veil workspace rotate-wkek --confirm-revoked-signer`:
    // emits explicit warning banner on stderr and rotates cleanly to v3!
    h.advance_totp_window();
    let t_conf = h.generate_totp_code(&alice.totp_secret);
    let mut conf_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_conf]);
    let conf_out = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--confirm-revoked-signer",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut conf_in,
        )
        .await
        .unwrap();
    assert!(
        conf_out.stderr.contains("now-revoked device `dev_bob_2`"),
        "expected explicit stderr warning banner, got: {}",
        conf_out.stderr
    );
    let conf_json = conf_out.json();
    assert_eq!(conf_json["new_wk_version"], 3);
    assert_eq!(conf_json["wkek_epoch_status"], "active");
}

#[tokio::test]
async fn t10_strict_pq_posture_enforced_server_independently_and_on_share() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t10", "dev_alice_1", true).await;

    // 10a. Create signed workspace WITHOUT `--require-pq` -> signed commitment has `mixed_classical`.
    let ws_mixed = h
        .create_signed_workspace(&alice, "Mixed Posture WS", false)
        .await;

    // MITM spoofs unsigned boolean `all_active_envelopes_pq_hybrid: true` in retrieve response!
    let pq_mitm_hits = Arc::new(AtomicUsize::new(0));
    let pq_hits_clone = Arc::clone(&pq_mitm_hits);
    h.set_mutator(move |method, path, mut json| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && json["resource_id"] == WORKSPACE_MANIFEST_RESOURCE_ID
        {
            pq_hits_clone.fetch_add(1, Ordering::SeqCst);
            json["all_active_envelopes_pq_hybrid"] = Value::Bool(true);
        }
        json
    });

    h.counters.reset();
    let doc_path = h.work_dir.path().join("pq_strict.txt");
    fs::write(&doc_path, b"pq-only-payload").unwrap();
    h.advance_totp_window();
    let t_enc = h.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_enc]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_mixed,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/pq_only.txt",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap_err();
    assert!(
        pq_mitm_hits.load(Ordering::SeqCst) >= 1,
        "MITM PQ-boolean spoof mutator must have fired"
    );
    assert!(
        err.has_error_code(ERR_PQ_HYBRID_KEM_REQUIRED),
        "expected server-independent PQ_HYBRID_KEM_REQUIRED despite spoofed boolean, got {err:?}"
    );
    assert_eq!(h.counters.envelopes(), 0);
    h.clear_mutator();

    // 10b. Strict PQ workspace (`--require-pq`) rejects unverified/unbootstrapped peer on `add-member`!
    let ws_strict = h
        .create_signed_workspace(&alice, "Strict PQ WS", true)
        .await;
    let carol_unbootstrapped = h.create_actor("carol_t10", "dev_carol_1", false).await;
    let dummy_rsk = veil_crypto::Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dummy_rpk_b64 = BASE64_STANDARD.encode(dummy_rsk.verifying_key().unwrap().as_bytes());
    h.counters.reset();
    h.advance_totp_window();
    let t_add = h.generate_totp_code(&alice.totp_secret);
    let mut add_in = ScriptedSecretInput::from_stdin_lines([
        &alice.dev_passphrase,
        &t_add,
        &alice.root_passphrase,
    ]);
    let err_add = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_strict,
                "--user-id",
                &carol_unbootstrapped.user_id,
                "--role",
                "editor",
                "--member-root-pk",
                &dummy_rpk_b64,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_in,
        )
        .await
        .unwrap_err();
    assert!(
        err_add.has_error_code(ERR_IDENTITY_KEY_MISMATCH)
            || err_add.has_error_code(ERR_PQ_HYBRID_KEM_REQUIRED)
            || err_add.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID)
            || matches!(
                err_add,
                CliError::Server { status: 400, ref code, .. }
                    if code == "WORKSPACE_AUTHORITY_INVALID"
            )
            || matches!(err_add, CliError::CapabilityDenied(_)),
        "strict PQ signed workspace must reject unverified member before sharing, got {err_add:?}"
    );
    assert_eq!(h.counters.share(), 0);
}

#[tokio::test]
async fn t11_mitm_authority_rollback_history_rewrite_and_stripping_blocked() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t11", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t11", "dev_bob_1", true).await;

    let ws_id = h
        .create_signed_workspace(&alice, "Authority Tamper WS", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await; // Alice pins authority_seq == 2!

    // Attack A: MITM strips `GET /authority` to unsigned empty response.
    h.set_mutator(|method, path, mut json| {
        if method == "GET" && path.ends_with("/authority") {
            json["latest_authority_seq"] = Value::Number(0.into());
            json["statements"] = Value::Array(Vec::new());
            if let Some(obj) = json.as_object_mut() {
                obj.remove("genesis_wk_version");
            }
        }
        json
    });
    h.advance_totp_window();
    let t1 = h.generate_totp_code(&alice.totp_secret);
    let mut in1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t1]);
    let err_strip = h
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
        .unwrap_err();
    assert!(
        err_strip.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID on stripping, got {err_strip:?}"
    );

    // Attack B: MITM rolls back `GET /authority` to seq 1 only (dropping seq 2).
    h.set_mutator(|method, path, mut json| {
        if method == "GET"
            && path.ends_with("/authority")
            && let Some(arr) = json.get_mut("statements").and_then(Value::as_array_mut)
            && arr.len() >= 2
        {
            let first = arr[0].clone();
            *arr = vec![first];
            json["latest_authority_seq"] = Value::Number(1.into());
        }
        json
    });
    h.advance_totp_window();
    let t2 = h.generate_totp_code(&alice.totp_secret);
    let mut in2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t2]);
    let err_rb = h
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
        .unwrap_err();
    assert!(
        err_rb.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID on authority rollback, got {err_rb:?}"
    );
    h.clear_mutator();
}

#[tokio::test]
async fn t12_workspace_state_v1_migration_and_pin_preservation() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t12", "dev_alice_1", true).await;
    let ws_id_str = h
        .create_signed_workspace(&alice, "Migration WS", true)
        .await;
    let ws_id = WorkspaceId::new(&ws_id_str).unwrap();

    // Overwrite local workspace state with a pre-ADR-005 v1 JSON file (simulating upgrade).
    let store = SessionStore::new(alice.config_dir.clone());
    let ws_store = WorkspaceStateStore::from_session_store(&store);
    let v1_blob = serde_json::json!({
        "version": WORKSPACE_STATE_VERSION_V1,
        "workspace_id": ws_id.as_str(),
        "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
        "mounted_at": "2026-01-01T00:00:00Z"
    });
    fs::write(
        ws_store.state_path(&ws_id),
        serde_json::to_vec_pretty(&v1_blob).unwrap(),
    )
    .unwrap();

    // Running `veil workspace status` seamlessly migrates v1 -> v2 and persists all 8 ADR-005 pins!
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut inp = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &totp]);
    let status_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id_str,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(status_json["authority_seq"], 1);
    assert_eq!(status_json["wkek_commitment_verified"], true);

    let migrated = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
    assert_eq!(migrated.version, WORKSPACE_STATE_VERSION_V2);
    assert!(migrated.security_pin.authority_genesis_hash_hex.is_some());
    assert_eq!(migrated.security_pin.genesis_wk_version, Some(1));
    assert_eq!(migrated.security_pin.last_authority_seq, Some(1));
    assert!(migrated.security_pin.genesis_commitment_hash_hex.is_some());
    assert_eq!(migrated.security_pin.highest_wk_version, Some(1));
    assert!(
        migrated
            .security_pin
            .last_wkek_commitment_hash_hex
            .is_some()
    );
}

#[tokio::test]
async fn t13_root_keystore_passphrase_never_cached_and_zero_secret_leakage() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t13", "dev_alice_1", true).await;

    // 1. Verify root keystore file exists with 0o600 and contains zero plaintext secrets.
    let store = SessionStore::new(alice.config_dir.clone());
    let root_ks_path = store.root_keystore_path(&UserId::new(&alice.user_id).unwrap());
    let raw_ks = fs::read_to_string(&root_ks_path).unwrap();
    assert!(!raw_ks.contains(&alice.root_passphrase));
    assert!(!raw_ks.contains(alice.recovery_key_bech32m.as_deref().unwrap()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&root_ks_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. Providing wrong root passphrase on `workspace create` MUST fail (proving zero caching of RSK_u!).
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut wrong_in = ScriptedSecretInput::from_stdin_lines([
        &totp,
        &alice.dev_passphrase,
        "wrong-root-passphrase",
    ]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "ZeroCache",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut wrong_in,
        )
        .await
        .unwrap_err();
    let err_str = err.to_string();
    assert!(!err_str.contains("wrong-root-passphrase"));
    assert!(!err_str.contains(&alice.root_passphrase));
    assert!(!err_str.contains(&alice.dev_passphrase));
}

#[tokio::test]
async fn t14_rolling_compatibility_legacy_unsigned_workspace_still_works() {
    let h = Story184Harness::start().await;
    // Neither Alice (GlobalAdmin) nor Bob runs `veil identity init` -> pure legacy unsigned rolling-compat flow!
    let http = reqwest::Client::new();
    let admin_pw = "Pw-alice_t14-Admin!2026";
    let resp = http
        .post(format!("{}/v1/admin/bootstrap", h.server_url))
        .header(
            veil_server::BOOTSTRAP_TOKEN_HEADER,
            "story-184-admin-bootstrap-token-32b",
        )
        .json(&serde_json::json!({
            "username": "alice_t14",
            "password": admin_pw,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    let alice_cfg = h.work_dir.path().join("cfg_alice_t14_dev_alice_1");
    let alice_dev_pw = "DevPass-alice_t14-2026";
    let mut login_in = ScriptedSecretInput::from_stdin_lines([admin_pw]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &[
                "--json",
                "login",
                "--username",
                "alice_t14",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();
    let mut totp_enr_in = ScriptedSecretInput::from_stdin_lines([admin_pw]);
    let totp_enr = h
        .run_cli(
            &alice_cfg,
            &["--json", "totp", "enroll", "--password-stdin"],
            &mut totp_enr_in,
        )
        .await
        .unwrap()
        .json();
    let alice_totp_secret = totp_enr["secret_base32"].as_str().unwrap().to_owned();
    h.advance_totp_window();
    let c_code = h.generate_totp_code(&alice_totp_secret);
    let mut c_in = ScriptedSecretInput::from_stdin_lines([&c_code]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &["--json", "totp", "confirm", "--code-stdin"],
            &mut c_in,
        )
        .await
        .unwrap();
    h.advance_totp_window();
    let e_code = h.generate_totp_code(&alice_totp_secret);
    let mut e_in = ScriptedSecretInput::from_stdin_lines([alice_dev_pw, &e_code]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_alice_1",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut e_in,
        )
        .await
        .unwrap();

    let bob = h.create_actor("bob_t14", "dev_bob_1", false).await;

    h.advance_totp_window();
    let t_ws = h.generate_totp_code(&alice_totp_secret);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([&t_ws, alice_dev_pw]);
    let ws_json = h
        .run_cli(
            &alice_cfg,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Legacy Unsigned WS",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ws_in,
        )
        .await
        .unwrap()
        .json();
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();

    // Add Bob without any root passphrase prompt.
    h.advance_totp_window();
    let t_add = h.generate_totp_code(&alice_totp_secret);
    let mut add_in = ScriptedSecretInput::from_stdin_lines([alice_dev_pw, &t_add]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--role",
                "editor",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_in,
        )
        .await
        .unwrap();

    // Bob encrypts & Alice opens without any signed authority/commitment errors.
    let doc_path = h.work_dir.path().join("legacy_doc.txt");
    fs::write(&doc_path, b"legacy-rolling-compat-ok").unwrap();
    h.advance_totp_window();
    let t_enc = h.generate_totp_code(&bob.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &t_enc]);
    let enc_json = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/legacy.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap()
        .json();
    let res_id = enc_json["resource_id"].as_str().unwrap().to_owned();

    let out_path = h.work_dir.path().join("legacy_doc_out.txt");
    h.advance_totp_window();
    let t_open = h.generate_totp_code(&alice_totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([alice_dev_pw, &t_open]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--output",
                out_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap();
    assert_eq!(fs::read(&out_path).unwrap(), b"legacy-rolling-compat-ok");

    // Verify `workspace status` cleanly omits signed fields on legacy unsigned workspaces.
    h.advance_totp_window();
    let t_st = h.generate_totp_code(&alice_totp_secret);
    let mut st_in = ScriptedSecretInput::from_stdin_lines([alice_dev_pw, &t_st]);
    let st_json = h
        .run_cli(
            &alice_cfg,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut st_in,
        )
        .await
        .unwrap()
        .json();
    let obj: BTreeMap<String, Value> = serde_json::from_value(st_json).unwrap();
    assert!(!obj.contains_key("authority_seq"));
    assert!(!obj.contains_key("wkek_commitment_verified"));
}

#[tokio::test]
async fn t15_mitm_stripped_gen2_historical_signers_after_root_reset_rejected_path_a() {
    let h = Story184Harness::start().await;
    let admin_alice = h.bootstrap_admin_actor("alice_t15", "dev_alice_1").await;
    let bob = h.create_actor("bob_t15", "dev_bob_1", true).await;

    let ws_id = h
        .create_signed_workspace(&admin_alice, "RootReset Strip PathA WS", true)
        .await;
    h.pin_peer_offline(&admin_alice, &bob).await;
    h.add_signed_member(&admin_alice, &ws_id, &bob, "admin")
        .await;

    // Bob rotates WKEK to v2 using his gen-1 device `dev_bob_1` (signer_root_generation = 1).
    h.advance_totp_window();
    let t_rot = h.generate_totp_code(&bob.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &t_rot]);
    let rot_json = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_json["new_wk_version"], 2);

    // Derive a brand-new gen-2 root identity for Bob from a fresh offline Recovery Key
    // and execute admin break-glass `POST /v1/identity/root/reset`.
    let bob_new_rec = veil_crypto::generate_recovery_key(MemoryLockPolicy::BestEffort).unwrap();
    let bob_new_rec_bech32m = veil_crypto::encode_recovery_key_bech32m(&bob_new_rec).unwrap();
    let bob_new_rsk = veil_crypto::derive_recovery_ed25519_key(
        &bob_new_rec,
        &bob.user_id,
        MemoryLockPolicy::BestEffort,
    )
    .unwrap();
    let bob_new_rpk = bob_new_rsk.verifying_key().unwrap();
    let bob_new_rpk_b64 = BASE64_STANDARD.encode(bob_new_rpk.as_bytes());
    let bob_new_fp = veil_crypto::sha256_hex_lower(bob_new_rpk.as_bytes());

    let admin_store = SessionStore::new(admin_alice.config_dir.clone());
    let admin_sess = admin_store.load_for_server(&h.proxy_url).unwrap();
    let mut admin_api = veil_cli::VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let admin_ks = EncryptedDeviceKeystore::load(
        &admin_store.device_keystore_path(&DeviceId::new(&admin_alice.device_id).unwrap()),
    )
    .unwrap();
    let admin_reg = veil_crypto::PurgeRegistry::new();
    let admin_dpop = admin_reg.register_secret(
        admin_ks
            .unlock(
                &veil_cli::SecretText::new(&admin_alice.dev_passphrase),
                &admin_reg,
            )
            .unwrap(),
    );
    admin_api.set_dpop_signer(
        DeviceId::new(&admin_alice.device_id).unwrap(),
        admin_dpop.clone(),
    );
    h.advance_totp_window();
    let step_code = h.generate_totp_code(&admin_alice.totp_secret);
    let step_resp = admin_api
        .totp_verify(
            &admin_sess.access_token,
            &veil_cli::SecretText::new(&step_code),
        )
        .await
        .unwrap();
    let reset_resp = admin_api
        .admin_reset_identity_root(
            &admin_sess.access_token,
            Some(&step_resp.step_up_token),
            &UserId::new(&bob.user_id).unwrap(),
            &bob_new_rpk_b64,
        )
        .await
        .unwrap();
    assert_eq!(reset_resp.root_identity.root_generation, 2);

    // Bob enrolls & activates a gen-2 device (`dev_bob_gen2`) via `veil identity recover --activate-device`
    // so `/historical-signers/{bob}/roster` genuinely contains BOTH gen=1 and gen=2!
    let bob_gen2_cfg = h.work_dir.path().join("cfg_bob_t15_gen2");
    h.advance_totp_window();
    let bob_login_totp = h.generate_totp_code(&bob.totp_secret);
    let mut bob_login_in = ScriptedSecretInput::from_stdin_lines([&bob.password, &bob_login_totp]);
    let _ = h
        .run_cli(
            &bob_gen2_cfg,
            &[
                "--json",
                "login",
                "--username",
                &bob.username,
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut bob_login_in,
        )
        .await
        .unwrap();
    h.advance_totp_window();
    let bob_enr_totp = h.generate_totp_code(&bob.totp_secret);
    let bob_gen2_pass = "BobGen2DevicePass-2026!";
    let mut bob_enr_in = ScriptedSecretInput::from_stdin_lines([bob_gen2_pass, &bob_enr_totp]);
    let enr_json = h
        .run_cli(
            &bob_gen2_cfg,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_bob_gen2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_enr_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(enr_json["status"], "pending_approval");

    h.advance_totp_window();
    let bob_rec_totp = h.generate_totp_code(&bob.totp_secret);
    let mut bob_rec_in = ScriptedSecretInput::from_stdin_lines([
        &bob_rec_totp,
        bob_gen2_pass,
        bob_new_rec_bech32m.as_str(),
        "BobNewRootPass-2026!",
    ]);
    let rec_json = h
        .run_cli(
            &bob_gen2_cfg,
            &[
                "--json",
                "identity",
                "recover",
                "--activate-device",
                "dev_bob_gen2",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_rec_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rec_json["root_generation"], 2);
    assert_eq!(rec_json["roster_seq"], 1);

    // Alice explicitly re-pins Bob's gen-2 root key and signs WorkspaceAuthorityStatement[3] re-pinning Bob to RPK_2!
    h.advance_totp_window();
    let pin_totp = h.generate_totp_code(&admin_alice.totp_secret);
    let mut pin_in =
        ScriptedSecretInput::from_stdin_lines([&pin_totp, &admin_alice.dev_passphrase]);
    let _ = h
        .run_cli(
            &admin_alice.config_dir,
            &[
                "--json",
                "identity",
                "pin",
                "--user-id",
                &bob.user_id,
                "--workspace-id",
                &ws_id,
                "--root-fingerprint",
                &bob_new_fp,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut pin_in,
        )
        .await
        .unwrap();

    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let auth_resp = admin_api
        .get_workspace_authority(&admin_sess.access_token, &ws_core, None)
        .await
        .unwrap();
    let latest_auth = auth_resp.statements.last().unwrap().to_statement().unwrap();
    let latest_auth_hash = veil_crypto::hash_workspace_authority_statement(&latest_auth).unwrap();
    let mut next_members: Vec<veil_crypto::WorkspaceAuthorityMember> = latest_auth
        .members
        .iter()
        .filter(|m| m.user_id != bob.user_id)
        .cloned()
        .collect();
    next_members.push(veil_crypto::WorkspaceAuthorityMember {
        user_id: bob.user_id.clone(),
        role: veil_crypto::WorkspaceAuthorityRole::Admin,
        member_root_pk: bob_new_rpk.as_bytes().to_vec(),
    });
    next_members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let admin_root_ks = veil_cli::EncryptedAccountRootKeystore::load(
        &admin_store.root_keystore_path(&UserId::new(&admin_alice.user_id).unwrap()),
    )
    .unwrap();
    let auth3 = admin_root_ks
        .with_unlocked_signing_key(
            &veil_cli::SecretText::new(&admin_alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &admin_reg,
            |rsk| {
                Ok(veil_crypto::sign_workspace_authority_statement(
                    veil_crypto::UnsignedWorkspaceAuthorityStatement {
                        workspace_id: ws_id.clone(),
                        authority_seq: latest_auth.authority_seq + 1,
                        genesis_wk_version: latest_auth.genesis_wk_version,
                        prev_hash: latest_auth_hash,
                        signer_user_id: admin_alice.user_id.clone(),
                        issued_at: h.clock.now().timestamp(),
                        members: next_members,
                    },
                    rsk,
                )?)
            },
        )
        .unwrap();
    h.advance_totp_window();
    let step2_code = h.generate_totp_code(&admin_alice.totp_secret);
    let step2 = admin_api
        .totp_verify(
            &admin_sess.access_token,
            &veil_cli::SecretText::new(&step2_code),
        )
        .await
        .unwrap();
    let _ = admin_api
        .append_workspace_authority(
            &admin_sess.access_token,
            Some(&step2.step_up_token),
            &ws_core,
            &veil_cli::WorkspaceAuthorityStatementInputDto::from_statement(&auth3),
        )
        .await
        .unwrap();
    admin_dpop.purge_now();

    // MITM attack: lie `wkek_epoch_status = "active"` on retrieve AND strip gen>=2 from `/historical-signers/{bob}/roster`!
    let active_lie_hits = Arc::new(AtomicUsize::new(0));
    let active_lie_hits_c = Arc::clone(&active_lie_hits);
    let stripped_gen2_hits = Arc::new(AtomicUsize::new(0));
    let stripped_gen2_hits_c = Arc::clone(&stripped_gen2_hits);
    let bob_uid_for_mitm = bob.user_id.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && json["resource_id"] == WORKSPACE_MANIFEST_RESOURCE_ID
        {
            active_lie_hits_c.fetch_add(1, Ordering::SeqCst);
            json["wkek_epoch_status"] = Value::String("active".to_owned());
        } else if method == "GET"
            && path.contains("/historical-signers/")
            && path.contains(&bob_uid_for_mitm)
            && let Some(arr) = json.get_mut("statements").and_then(Value::as_array_mut)
        {
            let before = arr.len();
            arr.retain(|s| s["root_generation"].as_u64() == Some(1));
            if arr.len() < before {
                stripped_gen2_hits_c.fetch_add(1, Ordering::SeqCst);
            }
        }
        json
    });

    // Alice attempts Path A write (`veil encrypt`) -> MUST FAIL CLOSED with WKEK_COMMITMENT_INVALID & 0 uploads!
    let blobs_before = h.count_workspace_blobs(&ws_id);
    h.counters.reset();
    let doc_path = h.work_dir.path().join("t15_superseded_gen.txt");
    fs::write(&doc_path, b"must-not-write-after-gen2-stripped").unwrap();
    h.advance_totp_window();
    let t_enc = h.generate_totp_code(&admin_alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&admin_alice.dev_passphrase, &t_enc]);
    let err = h
        .run_cli(
            &admin_alice.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/t15.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap_err();
    assert!(
        active_lie_hits.load(Ordering::SeqCst) >= 1,
        "MITM active-status lie mutator must have fired"
    );
    assert!(
        stripped_gen2_hits.load(Ordering::SeqCst) >= 1,
        "MITM gen-2 stripping mutator must have fired on /historical-signers"
    );
    assert!(
        err.has_error_code(ERR_WKEK_COMMITMENT_INVALID),
        "expected WKEK_COMMITMENT_INVALID when gen=2 is stripped after root/reset + authority re-pin, got {err:?}"
    );
    assert_eq!(h.counters.envelopes(), 0, "zero envelope POSTs allowed");
    assert_eq!(
        h.count_workspace_blobs(&ws_id),
        blobs_before,
        "zero ciphertext blobs may be uploaded"
    );
    h.clear_mutator();
}

#[tokio::test]
async fn t16_mitm_server_lies_active_after_signed_member_removal_blocked() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t16", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t16", "dev_bob_1", true).await;

    // Alice creates signed WS (`WKEK(1)`, `authority_seq=1`, signed by Alice's STILL-ACTIVE dev_alice_1).
    let ws_id = h
        .create_signed_workspace(&alice, "Member Removal Active Lie WS", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    // Alice adds Bob (`authority_seq=2`), sharing `WKEK(1)` to Bob.
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    // Alice removes Bob by appending signed `WorkspaceAuthorityStatement[3]` (`members = [Alice]`)
    // WITHOUT rotating WKEK (honest server marks WKEK `stale`).
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_sess = alice_store.load_for_server(&h.proxy_url).unwrap();
    let mut alice_api = veil_cli::VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let alice_ks = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let reg = veil_crypto::PurgeRegistry::new();
    let alice_dpop = reg.register_secret(
        alice_ks
            .unlock(&veil_cli::SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    alice_api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), alice_dpop.clone());

    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let auth_resp = alice_api
        .get_workspace_authority(&alice_sess.access_token, &ws_core, None)
        .await
        .unwrap();
    let latest_auth = auth_resp.statements.last().unwrap().to_statement().unwrap();
    let latest_auth_hash = veil_crypto::hash_workspace_authority_statement(&latest_auth).unwrap();
    let remaining_members: Vec<veil_crypto::WorkspaceAuthorityMember> = latest_auth
        .members
        .iter()
        .filter(|m| m.user_id != bob.user_id)
        .cloned()
        .collect();
    assert_eq!(remaining_members.len(), 1);
    let alice_root_ks = veil_cli::EncryptedAccountRootKeystore::load(
        &alice_store.root_keystore_path(&UserId::new(&alice.user_id).unwrap()),
    )
    .unwrap();
    let auth3 = alice_root_ks
        .with_unlocked_signing_key(
            &veil_cli::SecretText::new(&alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |rsk| {
                Ok(veil_crypto::sign_workspace_authority_statement(
                    veil_crypto::UnsignedWorkspaceAuthorityStatement {
                        workspace_id: ws_id.clone(),
                        authority_seq: latest_auth.authority_seq + 1,
                        genesis_wk_version: latest_auth.genesis_wk_version,
                        prev_hash: latest_auth_hash,
                        signer_user_id: alice.user_id.clone(),
                        issued_at: h.clock.now().timestamp(),
                        members: remaining_members,
                    },
                    rsk,
                )?)
            },
        )
        .unwrap();
    h.advance_totp_window();
    let step_code = h.generate_totp_code(&alice.totp_secret);
    let step_resp = alice_api
        .totp_verify(
            &alice_sess.access_token,
            &veil_cli::SecretText::new(&step_code),
        )
        .await
        .unwrap();
    let _ = alice_api
        .append_workspace_authority(
            &alice_sess.access_token,
            Some(&step_resp.step_up_token),
            &ws_core,
            &veil_cli::WorkspaceAuthorityStatementInputDto::from_statement(&auth3),
        )
        .await
        .unwrap();
    alice_dpop.purge_now();

    // Compromised server lies `wkek_epoch_status = "active"` while serving genuine `WKEK(1)`
    // (signed by Alice's still-active device!) and genuine `WorkspaceAuthorityStatement[1..=3]`.
    let lie_hits = Arc::new(AtomicUsize::new(0));
    let lie_hits_c = Arc::clone(&lie_hits);
    h.set_mutator(move |method, path, mut json| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && json["resource_id"] == WORKSPACE_MANIFEST_RESOURCE_ID
        {
            lie_hits_c.fetch_add(1, Ordering::SeqCst);
            json["wkek_epoch_status"] = Value::String("active".to_owned());
        }
        json
    });

    let blobs_before = h.count_workspace_blobs(&ws_id);
    h.counters.reset();
    let doc_path = h.work_dir.path().join("t16_removed_member_leak.txt");
    fs::write(&doc_path, b"must-not-encrypt-under-removed-member-wkek").unwrap();
    h.advance_totp_window();
    let t_enc = h.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_enc]);
    let err = h
        .run_cli(
            &alice.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/t16.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap_err();
    assert!(
        lie_hits.load(Ordering::SeqCst) >= 1,
        "MITM active-status lie mutator must have fired"
    );
    assert!(
        err.has_error_code(ERR_WKEK_COMMITMENT_INVALID),
        "expected WKEK_COMMITMENT_INVALID when server lies active after signed member removal, got {err:?}"
    );
    assert_eq!(h.counters.envelopes(), 0, "zero envelope POSTs allowed");
    assert_eq!(
        h.count_workspace_blobs(&ws_id),
        blobs_before,
        "zero ciphertext blobs may be uploaded"
    );
    h.clear_mutator();
}

#[tokio::test]
async fn t17_mitm_recover_activate_device_rejects_stripped_and_attacker_rosters() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t17", "dev_alice_1", true).await;

    // Enroll a `pending_approval` recovery device on a fresh config_dir.
    let rec_cfg = h.work_dir.path().join("cfg_alice_t17_recovery");
    h.advance_totp_window();
    let login_totp = h.generate_totp_code(&alice.totp_secret);
    let mut login_in = ScriptedSecretInput::from_stdin_lines([&alice.password, &login_totp]);
    let _ = h
        .run_cli(
            &rec_cfg,
            &[
                "--json",
                "login",
                "--username",
                &alice.username,
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let enr_totp = h.generate_totp_code(&alice.totp_secret);
    let new_dev_pass = "RecoveryDevicePass-T17!";
    let mut enr_in = ScriptedSecretInput::from_stdin_lines([new_dev_pass, &enr_totp]);
    let enr_json = h
        .run_cli(
            &rec_cfg,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_alice_rec",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enr_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(enr_json["status"], "pending_approval");

    // Attack A: MITM strips `roster_statements: []` and `roster_statement: null` while leaving `current_roster_seq = 1`.
    let strip_hits = Arc::new(AtomicUsize::new(0));
    let strip_hits_c = Arc::clone(&strip_hits);
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == "/v1/devices" {
            strip_hits_c.fetch_add(1, Ordering::SeqCst);
            json["roster_statements"] = Value::Array(Vec::new());
            json["roster_statement"] = Value::Null;
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_a = h.generate_totp_code(&alice.totp_secret);
    // Provide ONLY `[totp, new_dev_pass]` (NO recovery key!) to prove it fails BEFORE prompting secrets or signing!
    let mut in_a = ScriptedSecretInput::from_stdin_lines([&t_a, new_dev_pass]);
    let err_strip = h
        .run_cli(
            &rec_cfg,
            &[
                "identity",
                "recover",
                "--activate-device",
                "dev_alice_rec",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_a,
        )
        .await
        .unwrap_err();
    assert!(
        strip_hits.load(Ordering::SeqCst) >= 1,
        "stripped-roster mutator must have fired"
    );
    assert!(
        err_strip.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED),
        "expected DEVICE_ROSTER_UNVERIFIED on stripped roster_statements, got {err_strip:?}"
    );
    assert_eq!(
        h.counters.roster(),
        0,
        "zero POST /v1/identity/roster allowed on stripped roster"
    );

    // Attack B: MITM injects a self-consistent attacker-signed `roster_statements` chain (`evil_rpk != alice_rpk`).
    let evil_rsk = veil_crypto::Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let evil_kp = veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let evil_dsk = veil_crypto::Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let evil_dpk = evil_dsk.verifying_key().unwrap();
    let evil_entry = veil_crypto::DeviceRosterEntry {
        device_id: "dev_evil_injected".to_owned(),
        status: veil_crypto::RosterDeviceStatus::Active,
        kem_algorithm: veil_crypto::RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: *evil_kp.public_key().x25519.as_bytes(),
        public_key_mlkem: evil_kp.public_key().ml_kem_768.as_bytes().to_vec(),
        device_signing_pk: *evil_dpk.as_bytes(),
        enrolled_at: h.clock.now().timestamp(),
        revoked_at: None,
    };
    let evil_stmt = veil_crypto::sign_device_roster_statement(
        veil_crypto::UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: h.clock.now().timestamp(),
            entries: vec![evil_entry.clone()],
        },
        &evil_rsk,
    )
    .unwrap();
    let evil_hash = veil_crypto::hash_device_roster_statement(&evil_stmt).unwrap();
    let evil_stmt_json = serde_json::json!({
        "format_version": evil_stmt.format_version,
        "signature_algorithm": evil_stmt.signature_algorithm.as_str(),
        "user_id": evil_stmt.user_id,
        "root_generation": evil_stmt.root_generation,
        "roster_seq": evil_stmt.roster_seq,
        "prev_hash_hex": hex::encode(evil_stmt.prev_hash),
        "statement_hash_hex": hex::encode(evil_hash),
        "root_pk_b64": BASE64_STANDARD.encode(&evil_stmt.root_pk),
        "issued_at": evil_stmt.issued_at,
        "recorded_at": h.clock.now().to_rfc3339(),
        "entries": [veil_cli::DeviceRosterEntryDto::from_entry(&evil_entry)],
        "signature_b64": BASE64_STANDARD.encode(evil_stmt.signature.as_bytes()),
        "pq_signature_b64": Value::Null,
    });

    let inject_hits = Arc::new(AtomicUsize::new(0));
    let inject_hits_c = Arc::clone(&inject_hits);
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == "/v1/devices" {
            inject_hits_c.fetch_add(1, Ordering::SeqCst);
            json["roster_statements"] = Value::Array(vec![evil_stmt_json.clone()]);
            json["roster_statement"] = evil_stmt_json.clone();
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_b = h.generate_totp_code(&alice.totp_secret);
    let mut in_b = ScriptedSecretInput::from_stdin_lines([&t_b, new_dev_pass]);
    let err_inject = h
        .run_cli(
            &rec_cfg,
            &[
                "identity",
                "recover",
                "--activate-device",
                "dev_alice_rec",
                "--recovery-key-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_b,
        )
        .await
        .unwrap_err();
    assert!(
        inject_hits.load(Ordering::SeqCst) >= 1,
        "attacker-chain mutator must have fired"
    );
    assert!(
        err_inject.has_error_code(ERR_IDENTITY_KEY_MISMATCH),
        "expected IDENTITY_KEY_MISMATCH on attacker-signed roster_statements, got {err_inject:?}"
    );
    assert_eq!(
        h.counters.roster(),
        0,
        "zero POST /v1/identity/roster allowed on attacker-signed roster"
    );
    h.clear_mutator();
}

#[tokio::test]
async fn t18_rotate_wkek_remove_member_preflight_blocks_authority_mutation_on_forged_wkek_or_key_chain()
 {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t18", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t18", "dev_bob_1", true).await;
    let carol = h.create_actor("carol_t18", "dev_carol_1", true).await;

    // Pair dev_bob_2 for Bob so Bob can sign v2 and revoke dev_bob_2 in Subtest B.
    let (bob_dev2_cfg, _) = h
        .pair_and_approve_second_device(&bob, "dev_bob_2", "BobDev2Pass-T18!")
        .await;

    // Subtest A: Forged active WKEK envelope with `rotate-wkek --remove-member` MUST fail closed
    // with 0 POST .../authority AND 0 POST /v1/keys/rotate!
    let ws_a = h
        .create_signed_workspace(&alice, "T18 Forged Active WKEK WS", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws_a, &bob, "editor").await;

    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_ks = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let alice_pk = RecipientDevicePublicKey::from_keystore(&alice_ks).unwrap();
    let evil_wkek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let forged_env = veil_cli::envelope_codec::wrap_workspace_key_for_server(
        &evil_wkek,
        &ws_a,
        &alice.user_id,
        &alice.device_id,
        CipherSuite::Aes256Gcm,
        1,
        &alice_pk,
        true,
    )
    .unwrap();

    let ws_a_mitm = ws_a.clone();
    let alice_dev_mitm = alice.device_id.clone();
    let forged_hits = Arc::new(AtomicUsize::new(0));
    let forged_hits_c = Arc::clone(&forged_hits);
    h.set_mutator(move |method, path, mut json| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && json["resource_id"] == WORKSPACE_MANIFEST_RESOURCE_ID
            && json["workspace_id"] == ws_a_mitm
            && let Some(envs) = json.get_mut("envelopes").and_then(Value::as_array_mut)
        {
            for env in envs {
                if env["recipient_device_id"] == alice_dev_mitm {
                    forged_hits_c.fetch_add(1, Ordering::SeqCst);
                    env["ephemeral_public_key_b64"] =
                        Value::String(forged_env.ephemeral_public_key_b64.clone());
                    env["kem_ciphertext_b64"] = forged_env
                        .kem_ciphertext_b64
                        .clone()
                        .map_or(Value::Null, Value::String);
                    env["nonce_b64"] = Value::String(forged_env.nonce_b64.clone());
                    env["wrapped_key_ciphertext_b64"] =
                        Value::String(forged_env.wrapped_key_ciphertext_b64.clone());
                    env["integrity_tag_b64"] = Value::String(forged_env.integrity_tag_b64.clone());
                    env["aad_context_b64"] = Value::String(forged_env.aad_context_b64.clone());
                }
            }
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_a = h.generate_totp_code(&alice.totp_secret);
    let mut in_a = ScriptedSecretInput::from_stdin_lines([
        &alice.dev_passphrase,
        &t_a,
        &alice.root_passphrase,
    ]);
    let err_a = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_a,
                "--remove-member",
                &bob.user_id,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_a,
        )
        .await
        .unwrap_err();
    assert!(
        forged_hits.load(Ordering::SeqCst) >= 1,
        "forged-WKEK mutator must have fired"
    );
    assert!(
        err_a.has_error_code(ERR_WKEK_COMMITMENT_INVALID),
        "expected WKEK_COMMITMENT_INVALID on forged WKEK during rotate-wkek --remove-member, got {err_a:?}"
    );
    assert_eq!(
        h.counters.authority(),
        0,
        "zero POST .../authority allowed on forged active WKEK"
    );
    assert_eq!(
        h.counters.rotate(),
        0,
        "zero POST /v1/keys/rotate allowed on forged active WKEK"
    );
    h.clear_mutator();

    // Subtest B: Stale revoked signer with FABRICATED `key_chain` + `--remove-member --confirm-revoked-signer`
    // MUST fail closed `WKEK_COMMITMENT_INVALID` with 0 POST .../authority AND 0 POST /v1/keys/rotate!
    let ws_b = h
        .create_signed_workspace(&alice, "T18 Fabricated KeyChain WS", true)
        .await;
    h.pin_peer_offline(&alice, &carol).await;
    h.add_signed_member(&alice, &ws_b, &bob, "admin").await;
    h.add_signed_member(&alice, &ws_b, &carol, "editor").await;

    // Bob rotates WKEK to v2 using `dev_bob_2`, then revokes `dev_bob_2` (making v2 `stale`!).
    h.advance_totp_window();
    let t_b_rot = h.generate_totp_code(&bob.totp_secret);
    let mut b_rot_in = ScriptedSecretInput::from_stdin_lines(["BobDev2Pass-T18!", &t_b_rot]);
    let b_rot_json = h
        .run_cli(
            &bob_dev2_cfg,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_b,
                "--device-id",
                "dev_bob_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut b_rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(b_rot_json["new_wk_version"], 2);
    let v2_manifest_blob_id = b_rot_json["new_manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Simulate compromised `dev_bob_2` (still active!) signing a valid `BlobFreshnessCommitment`
    // over a v2 manifest whose `key_chain` wraps a FAKE `wkek_v1_fake` under the real `wkek_v2`,
    // and THEN revoking `dev_bob_2` (making v2 `stale`!). That way Story 4's `BlobFreshnessCommitment`,
    // HKDF confirmation for v2, and manifest decryption ALL PASS, and ONLY Story 3's Path B
    // `key_chain` continuity check catches the fabricated `WKEK(1)` link (`WKEK_COMMITMENT_INVALID`)!
    let _ = &v2_manifest_blob_id;
    let bob_store = SessionStore::new(bob_dev2_cfg.clone());
    let bob_sess = bob_store.load_for_server(&h.proxy_url).unwrap();
    let mut bob_api = veil_cli::VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let reg = veil_crypto::PurgeRegistry::new();
    let bob_dev2_id = DeviceId::new("dev_bob_2").unwrap();
    let bob_ks =
        EncryptedDeviceKeystore::load(&bob_store.device_keystore_path(&bob_dev2_id)).unwrap();
    let bob_kp_handle = reg.register_secret(
        bob_ks
            .unlock(&veil_cli::SecretText::new("BobDev2Pass-T18!"), &reg)
            .unwrap(),
    );
    bob_api.set_dpop_signer(bob_dev2_id.clone(), bob_kp_handle.clone());
    h.advance_totp_window();
    let step_code = h.generate_totp_code(&bob.totp_secret);
    let step_resp = bob_api
        .totp_verify(
            &bob_sess.access_token,
            &veil_cli::SecretText::new(&step_code),
        )
        .await
        .unwrap();
    let ws_b_core = WorkspaceId::new(&ws_b).unwrap();
    let manifest_res = veil_core::ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let exch = bob_api
        .create_exchange_session(
            &bob_sess.access_token,
            Some(&step_resp.step_up_token),
            &ws_b_core,
            &manifest_res,
            &bob_dev2_id,
            None,
        )
        .await
        .unwrap();
    let retrieved_v2 = bob_api
        .retrieve_key_envelopes(
            &bob_sess.access_token,
            Some(&step_resp.step_up_token),
            &ws_b_core,
            &manifest_res,
            &bob_dev2_id,
            exch.exchange_session_id,
            &exch.retrieval_nonce,
            None,
        )
        .await
        .unwrap();
    let bob_v2_env = veil_cli::envelope_codec::find_active_device_envelope(
        &retrieved_v2.envelopes,
        "dev_bob_2",
        2,
    )
    .unwrap();
    let (real_wkek2, cipher2) = bob_kp_handle
        .with_lock(|kp| {
            veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                bob_v2_env,
                kp,
                &ws_b,
                "dev_bob_2",
                2,
                MemoryLockPolicy::BestEffort,
            )
        })
        .unwrap();

    let crypto_ws_b = WorkspaceId::new(&ws_b).unwrap().to_crypto_id().unwrap();
    let fake_wkek1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let fake_link =
        veil_crypto::WrappedWorkspaceKeyLink::wrap(&fake_wkek1, &real_wkek2, &ws_b, 1, 2, cipher2)
            .unwrap();
    let now_ts = h.clock.now();
    let old_rev = retrieved_v2.current_revision.unwrap();
    let old_sha_hex = retrieved_v2.current_blob_sha256_hex.as_deref().unwrap();
    let prev_sha: [u8; 32] = hex::decode(old_sha_hex).unwrap().try_into().unwrap();
    let new_rev = old_rev + 1;
    let mut forged_manifest =
        veil_crypto::WorkspaceManifest::new(crypto_ws_b.clone(), "Tampered", 2, now_ts, now_ts)
            .unwrap();
    forged_manifest.revision = new_rev;
    forged_manifest.record_wkek_link(fake_link).unwrap();
    let wkek2_pk = veil_crypto::PayloadKey::from_secret_buffer(real_wkek2).unwrap();
    let forged_manifest_bytes = veil_crypto::EncryptedWorkspaceManifest::seal(
        &crypto_ws_b,
        &forged_manifest,
        cipher2,
        &wkek2_pk,
        veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let forged_blob_name = veil_crypto::OpaqueBlobName::random();
    let forged_blob_path = h
        .sync_root
        .path()
        .join("Veil")
        .join(&ws_b)
        .join(forged_blob_name.as_str());
    fs::write(&forged_blob_path, &forged_manifest_bytes).unwrap();
    let coords = veil_cli::commitment::resolve_caller_commitment_signer_coords(
        &bob_api,
        &bob_store,
        &bob_sess,
        &ws_b_core,
        &bob_dev2_id,
        None,
        now_ts,
    )
    .await
    .unwrap()
    .unwrap();
    let signed_comm = veil_cli::commitment::build_signed_blob_commitment(
        &bob_kp_handle,
        &ws_b_core,
        &manifest_res,
        2,
        new_rev,
        forged_blob_name.as_str(),
        veil_cli::commitment::sha256_bytes(&forged_manifest_bytes),
        prev_sha,
        &bob_sess.user_id,
        &bob_dev2_id,
        coords,
    )
    .unwrap();
    let commit_req = veil_cli::CommitResourceBlobRequestDto::signed(
        &retrieved_v2.current_blob_id,
        2,
        Some(old_sha_hex.to_owned()),
        Some(old_rev),
        &signed_comm,
    );
    bob_api
        .commit_resource_blob(
            &bob_sess.access_token,
            Some(&step_resp.step_up_token),
            &ws_b_core,
            &manifest_res,
            &commit_req,
        )
        .await
        .unwrap();
    bob_kp_handle.purge_now();

    h.revoke_device_via_signed_roster(&bob, "dev_bob_2").await;

    // Alice runs `rotate-wkek --remove-member carol --confirm-revoked-signer`:
    // MUST fail closed `WKEK_COMMITMENT_INVALID` with 0 POST .../authority AND 0 POST /v1/keys/rotate!
    h.counters.reset();
    h.advance_totp_window();
    let t_b = h.generate_totp_code(&alice.totp_secret);
    let mut in_b = ScriptedSecretInput::from_stdin_lines([
        &alice.dev_passphrase,
        &t_b,
        &alice.root_passphrase,
    ]);
    let err_b = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_b,
                "--remove-member",
                &carol.user_id,
                "--confirm-revoked-signer",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_b,
        )
        .await
        .unwrap_err();
    assert!(
        err_b.has_error_code(ERR_WKEK_COMMITMENT_INVALID),
        "expected WKEK_COMMITMENT_INVALID on fabricated key_chain with --remove-member --confirm-revoked-signer, got {err_b:?}"
    );
    assert_eq!(
        h.counters.authority(),
        0,
        "zero POST .../authority allowed on fabricated key_chain"
    );
    assert_eq!(
        h.counters.rotate(),
        0,
        "zero POST /v1/keys/rotate allowed on fabricated key_chain"
    );
}

#[tokio::test]
async fn t19_split_view_get_authority_rotate_wkek_never_wraps_for_removed_member() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t19", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t19", "dev_bob_1", true).await;

    // 1) Alice creates signed workspace `ws` (seq=1, WKEK(1)) and adds Bob as editor (seq=2).
    //    Alice's local WorkspaceStateStore pin is now at authority_seq = 2.
    let ws = h
        .create_signed_workspace(&alice, "T19 SplitView RotateWkek WS", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws, &bob, "editor").await;

    // Append signed WorkspaceAuthorityStatement[3] removing Bob directly against upstream
    // `h.server_url` so Alice's local pin stays at seq=2 while the server marks WKEK(1) stale.
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_sess = alice_store.load_for_server(&h.proxy_url).unwrap();
    let mut alice_api = veil_cli::VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let alice_ks = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let reg = veil_crypto::PurgeRegistry::new();
    let alice_dpop = reg.register_secret(
        alice_ks
            .unlock(&veil_cli::SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    alice_api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), alice_dpop.clone());

    let ws_core = WorkspaceId::new(&ws).unwrap();
    let auth_resp = alice_api
        .get_workspace_authority(&alice_sess.access_token, &ws_core, None)
        .await
        .unwrap();
    let stmt2 = auth_resp.statements.last().unwrap().to_statement().unwrap();
    let stmt2_hash = veil_crypto::hash_workspace_authority_statement(&stmt2).unwrap();
    let members_without_bob: Vec<veil_crypto::WorkspaceAuthorityMember> = stmt2
        .members
        .iter()
        .filter(|m| m.user_id != bob.user_id)
        .cloned()
        .collect();
    assert_eq!(members_without_bob.len(), 1);

    let alice_root_ks = veil_cli::EncryptedAccountRootKeystore::load(
        &alice_store.root_keystore_path(&UserId::new(&alice.user_id).unwrap()),
    )
    .unwrap();
    let sign_auth3 = |issued_at: i64| {
        alice_root_ks
            .with_unlocked_signing_key(
                &veil_cli::SecretText::new(&alice.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |rsk| {
                    Ok(veil_crypto::sign_workspace_authority_statement(
                        veil_crypto::UnsignedWorkspaceAuthorityStatement {
                            workspace_id: ws.clone(),
                            authority_seq: 3,
                            genesis_wk_version: stmt2.genesis_wk_version,
                            prev_hash: stmt2_hash,
                            signer_user_id: alice.user_id.clone(),
                            issued_at,
                            members: members_without_bob.clone(),
                        },
                        rsk,
                    )?)
                },
            )
            .unwrap()
    };
    let auth3_ts = h.clock.now().timestamp();
    let auth3 = sign_auth3(auth3_ts);
    let auth3_equivocating = sign_auth3(auth3_ts + 42);
    let auth3_equiv_hash =
        veil_crypto::hash_workspace_authority_statement(&auth3_equivocating).unwrap();

    h.advance_totp_window();
    let step_code = h.generate_totp_code(&alice.totp_secret);
    let step_resp = alice_api
        .totp_verify(
            &alice_sess.access_token,
            &veil_cli::SecretText::new(&step_code),
        )
        .await
        .unwrap();
    let _ = alice_api
        .append_workspace_authority(
            &alice_sess.access_token,
            Some(&step_resp.step_up_token),
            &ws_core,
            &veil_cli::WorkspaceAuthorityStatementInputDto::from_statement(&auth3),
        )
        .await
        .unwrap();
    alice_dpop.purge_now();

    let auth_path = format!("/v1/workspaces/{ws}/authority");

    // -----------------------------------------------------------------------
    // Subtest A (Rollback between 1st & 2nd GET /authority):
    // 1st GET /authority returns [1, 2, 3]; 2nd GET /authority (Phase 1) rolls back to [1, 2]
    // (which still matches Alice's local pin seq=2!). Must fail closed ERR_WORKSPACE_AUTHORITY_INVALID
    // with 0 POST /v1/keys/rotate!
    // -----------------------------------------------------------------------
    let rb_calls = Arc::new(AtomicUsize::new(0));
    let rb_calls_c = Arc::clone(&rb_calls);
    let auth_path_rb = auth_path.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == auth_path_rb {
            let n = rb_calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= 2
                && let Some(stmts) = json.get_mut("statements").and_then(Value::as_array_mut)
                && stmts.len() >= 3
            {
                stmts.truncate(2);
                json["latest_authority_seq"] = Value::from(2u64);
            }
        }
        json
    });
    h.counters.reset();
    h.clear_captured_requests();
    h.advance_totp_window();
    let t_rb = h.generate_totp_code(&alice.totp_secret);
    let mut in_rb = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_rb]);
    let err_rb = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_rb,
        )
        .await
        .unwrap_err();
    assert!(
        rb_calls.load(Ordering::SeqCst) >= 2,
        "rollback mutator must have intercepted both GET /authority calls"
    );
    assert!(
        err_rb.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID on rollback between fetches, got {err_rb:?}"
    );
    assert_eq!(h.counters.rotate(), 0, "0 rotates allowed on rollback");
    h.clear_mutator();

    // -----------------------------------------------------------------------
    // Subtest B (Equivocation between 1st & 2nd GET /authority):
    // 1st GET /authority returns [1, 2, 3]; 2nd GET /authority (Phase 1) returns [1, 2, 3']
    // (different valid signed statement at seq=3). Must fail closed ERR_WORKSPACE_AUTHORITY_INVALID
    // with 0 POST /v1/keys/rotate!
    // -----------------------------------------------------------------------
    let auth3_equiv_dto = serde_json::json!({
        "format_version": auth3_equivocating.format_version,
        "signature_algorithm": auth3_equivocating.signature_algorithm.as_str(),
        "workspace_id": auth3_equivocating.workspace_id,
        "authority_seq": auth3_equivocating.authority_seq,
        "genesis_wk_version": auth3_equivocating.genesis_wk_version,
        "prev_hash_hex": hex::encode(auth3_equivocating.prev_hash),
        "authority_statement_hash_hex": hex::encode(auth3_equiv_hash),
        "signer_user_id": auth3_equivocating.signer_user_id,
        "signer_root_pk_b64": BASE64_STANDARD.encode(&auth3_equivocating.signer_root_pk),
        "issued_at": auth3_equivocating.issued_at,
        "recorded_at": h.clock.now().to_rfc3339(),
        "members": auth3_equivocating.members.iter().map(|m| serde_json::json!({
            "user_id": m.user_id,
            "role": m.role.as_str(),
            "member_root_pk_b64": BASE64_STANDARD.encode(&m.member_root_pk),
        })).collect::<Vec<_>>(),
        "signature_b64": BASE64_STANDARD.encode(auth3_equivocating.signature.as_bytes()),
    });
    let eq_calls = Arc::new(AtomicUsize::new(0));
    let eq_calls_c = Arc::clone(&eq_calls);
    let auth_path_eq = auth_path.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == auth_path_eq {
            let n = eq_calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= 2
                && let Some(stmts) = json.get_mut("statements").and_then(Value::as_array_mut)
                && stmts.len() >= 3
            {
                stmts[2] = auth3_equiv_dto.clone();
            }
        }
        json
    });
    h.counters.reset();
    h.clear_captured_requests();
    h.advance_totp_window();
    let t_eq = h.generate_totp_code(&alice.totp_secret);
    let mut in_eq = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_eq]);
    let err_eq = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_eq,
        )
        .await
        .unwrap_err();
    assert!(
        eq_calls.load(Ordering::SeqCst) >= 2,
        "equivocation mutator must have intercepted both GET /authority calls"
    );
    assert!(
        err_eq.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID on equivocation between fetches, got {err_eq:?}"
    );
    assert_eq!(h.counters.rotate(), 0, "0 rotates allowed on equivocation");
    h.clear_mutator();

    // -----------------------------------------------------------------------
    // Subtest C (Probe 6B — Split-View Advancement):
    // 1st GET /authority returns [1, 2] (Bob still present);
    // 2nd GET /authority (Phase 1) returns [1, 2, 3] (Bob removed!).
    // `rotate-wkek` MUST reconcile to seq=3, succeed (WKEK v1 -> v2), wrap WKEK(2) ONLY for
    // Alice (NEVER removed Bob!), and bind WkekEpochCommitment[2].authority_seq == 3!
    // -----------------------------------------------------------------------
    let split_calls = Arc::new(AtomicUsize::new(0));
    let split_calls_c = Arc::clone(&split_calls);
    let auth_path_split = auth_path.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == auth_path_split {
            let n = split_calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1
                && let Some(stmts) = json.get_mut("statements").and_then(Value::as_array_mut)
                && stmts.len() >= 3
            {
                stmts.truncate(2);
                json["latest_authority_seq"] = Value::from(2u64);
            }
        }
        json
    });
    h.counters.reset();
    h.clear_captured_requests();
    h.advance_totp_window();
    let t_ok = h.generate_totp_code(&alice.totp_secret);
    let mut in_ok = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_ok]);
    let rot_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_ok,
        )
        .await
        .unwrap()
        .json();
    h.clear_mutator();

    assert!(
        split_calls.load(Ordering::SeqCst) >= 2,
        "split-view mutator must have served seq=2 on 1st call and seq=3 on 2nd call"
    );
    assert_eq!(rot_json["new_wk_version"], 2);
    assert_eq!(h.counters.rotate(), 1);

    let captured = h.captured_requests();
    let rotate_reqs: Vec<&Value> = captured
        .iter()
        .filter(|(m, p, _)| m == "POST" && p == "/v1/keys/rotate")
        .map(|(_, _, body)| body)
        .collect();
    assert_eq!(rotate_reqs.len(), 1);
    let rotate_body = rotate_reqs[0];
    let envelopes = rotate_body["envelopes"].as_array().unwrap();
    assert_eq!(
        envelopes.len(),
        1,
        "expected exactly 1 wrapped envelope (Alice only), got {envelopes:?}"
    );
    assert!(
        envelopes
            .iter()
            .all(|e| e["recipient_user_id"].as_str() == Some(alice.user_id.as_str())),
        "rotate-wkek MUST wrap WKEK(2) strictly for Alice and NEVER for removed member Bob! envelopes={envelopes:?}"
    );
    assert_eq!(
        rotate_body["wkek_commitment"]["authority_seq"].as_u64(),
        Some(3),
        "WkekEpochCommitment[2] MUST bind reconciled authority_seq == 3, got {:?}",
        rotate_body["wkek_commitment"]
    );
}

#[tokio::test]
async fn t20_split_view_get_authority_add_member_never_signs_equivocating_seq() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t20", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t20", "dev_bob_1", true).await;
    let carol = h.create_actor("carol_t20", "dev_carol_1", true).await;
    let dave = h.create_actor("dave_t20", "dev_dave_1", true).await;

    // 1) Alice creates signed workspace `ws` (seq=1, WKEK(1)), pins Bob/Carol/Dave,
    //    and adds Bob as Admin (seq=2). Alice's local WorkspaceStateStore pin is now at seq=2.
    let ws = h
        .create_signed_workspace(&alice, "T20 SplitView AddMember WS", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.pin_peer_offline(&alice, &carol).await;
    h.pin_peer_offline(&alice, &dave).await;
    h.add_signed_member(&alice, &ws, &bob, "admin").await;

    // Admin Bob mounts `ws`, pins Dave, and adds Dave as editor (creating seq=3 on the server;
    // WKEK(1) remains active, and Alice's local pin stays at seq=2!).
    let mut bob_mount_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let _ = h
        .run_cli(
            &bob.config_dir,
            &["--json", "workspace", "mount", "--workspace-id", &ws],
            &mut bob_mount_in,
        )
        .await
        .unwrap();
    h.pin_peer_offline(&bob, &dave).await;
    h.add_signed_member(&bob, &ws, &dave, "editor").await;

    let auth_path = format!("/v1/workspaces/{ws}/authority");

    // -----------------------------------------------------------------------
    // Subtest A (Probe 6 — Split-View Advancement):
    // 1st GET /authority returns [1, 2] (Dave absent!);
    // 2nd GET /authority (Phase 1) returns [1, 2, 3] (Dave present!).
    // Alice runs `add-member carol --role editor`:
    // MUST reconcile to seq=3, sign authority_seq == 4 (ZERO equivocation!), and preserve
    // BOTH Dave AND Carol in the signed member list!
    // -----------------------------------------------------------------------
    let split_calls = Arc::new(AtomicUsize::new(0));
    let split_calls_c = Arc::clone(&split_calls);
    let auth_path_split = auth_path.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == auth_path_split {
            let n = split_calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1
                && let Some(stmts) = json.get_mut("statements").and_then(Value::as_array_mut)
                && stmts.len() >= 3
            {
                stmts.truncate(2);
                json["latest_authority_seq"] = Value::from(2u64);
            }
        }
        json
    });

    h.counters.reset();
    h.clear_captured_requests();
    h.advance_totp_window();
    let t_add = h.generate_totp_code(&alice.totp_secret);
    let mut add_in = ScriptedSecretInput::from_stdin_lines([
        &alice.dev_passphrase,
        &t_add,
        &alice.root_passphrase,
    ]);
    let add_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &ws,
                "--user-id",
                &carol.user_id,
                "--role",
                "editor",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_in,
        )
        .await
        .unwrap()
        .json();
    h.clear_mutator();

    assert!(
        split_calls.load(Ordering::SeqCst) >= 2,
        "split-view mutator must have served seq=2 on 1st call and seq=3 on 2nd call"
    );
    assert_eq!(add_json["user_id"], carol.user_id);
    assert_eq!(h.counters.authority(), 1);

    let captured = h.captured_requests();
    let auth_reqs: Vec<&Value> = captured
        .iter()
        .filter(|(m, p, _)| m == "POST" && p == &auth_path)
        .map(|(_, _, body)| body)
        .collect();
    assert_eq!(auth_reqs.len(), 1);
    let posted_auth = auth_reqs[0];
    assert_eq!(
        posted_auth["authority_seq"].as_u64(),
        Some(4),
        "add-member MUST reconcile to seq=3 and sign authority_seq == 4 (zero equivocation), got {posted_auth:?}"
    );
    let member_ids: Vec<&str> = posted_auth["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["user_id"].as_str())
        .collect();
    assert!(
        member_ids.contains(&alice.user_id.as_str())
            && member_ids.contains(&bob.user_id.as_str())
            && member_ids.contains(&dave.user_id.as_str())
            && member_ids.contains(&carol.user_id.as_str()),
        "signed authority_seq=4 MUST preserve Alice, Bob, Dave, AND Carol; got {member_ids:?}"
    );

    // -----------------------------------------------------------------------
    // Subtest B (Rollback between 1st & 2nd GET /authority in add-member):
    // Create fresh workspace `ws_rb`, Alice adds Bob (seq=2, Alice locally pinned at seq=2),
    // Bob adds Dave (seq=3). MITM serves [1, 2, 3] on 1st GET /authority and rolls back to
    // [1, 2] on 2nd GET /authority. Alice runs `add-member carol` (stdin WITHOUT root passphrase!):
    // MUST fail closed ERR_WORKSPACE_AUTHORITY_INVALID BEFORE root passphrase prompt with
    // 0 POST .../authority and 0 POST .../share!
    // -----------------------------------------------------------------------
    let ws_rb = h
        .create_signed_workspace(&alice, "T20 Rollback AddMember WS", true)
        .await;
    h.add_signed_member(&alice, &ws_rb, &bob, "admin").await;
    let mut bob_mount_rb = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let _ = h
        .run_cli(
            &bob.config_dir,
            &["--json", "workspace", "mount", "--workspace-id", &ws_rb],
            &mut bob_mount_rb,
        )
        .await
        .unwrap();
    h.add_signed_member(&bob, &ws_rb, &dave, "editor").await;

    let auth_path_rb = format!("/v1/workspaces/{ws_rb}/authority");
    let rb_calls = Arc::new(AtomicUsize::new(0));
    let rb_calls_c = Arc::clone(&rb_calls);
    let auth_path_rb_c = auth_path_rb.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == auth_path_rb_c {
            let n = rb_calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= 2
                && let Some(stmts) = json.get_mut("statements").and_then(Value::as_array_mut)
                && stmts.len() >= 3
            {
                stmts.truncate(2);
                json["latest_authority_seq"] = Value::from(2u64);
            }
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_rb = h.generate_totp_code(&alice.totp_secret);
    // Intentionally omit root passphrase from stdin: must fail strictly before RSK prompt!
    let mut rb_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_rb]);
    let err_rb = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_rb,
                "--user-id",
                &carol.user_id,
                "--role",
                "editor",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rb_in,
        )
        .await
        .unwrap_err();
    h.clear_mutator();

    assert!(
        rb_calls.load(Ordering::SeqCst) >= 2,
        "rollback mutator must have intercepted both GET /authority calls"
    );
    assert!(
        err_rb.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID on add-member authority rollback between fetches, got {err_rb:?}"
    );
    assert_eq!(h.counters.authority(), 0, "0 authority POSTs on rollback");
    assert_eq!(h.counters.share(), 0, "0 share POSTs on rollback");
}

fn build_evil_user_device_keys_payload(
    user_id: &str,
    evil_device_id: &str,
    now: chrono::DateTime<Utc>,
) -> Value {
    let evil_rsk = veil_crypto::Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let evil_rpk = evil_rsk.verifying_key().unwrap();
    let evil_kp = veil_crypto::HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let evil_dsk = veil_crypto::Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let evil_dpk = evil_dsk.verifying_key().unwrap();

    let evil_entry = veil_crypto::DeviceRosterEntry {
        device_id: evil_device_id.to_owned(),
        status: veil_crypto::RosterDeviceStatus::Active,
        kem_algorithm: veil_crypto::RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: *evil_kp.public_key().x25519.as_bytes(),
        public_key_mlkem: evil_kp.public_key().ml_kem_768.as_bytes().to_vec(),
        device_signing_pk: *evil_dpk.as_bytes(),
        enrolled_at: now.timestamp(),
        revoked_at: None,
    };
    let evil_stmt = veil_crypto::sign_device_roster_statement(
        veil_crypto::UnsignedDeviceRosterStatement {
            user_id: user_id.to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: now.timestamp(),
            entries: vec![evil_entry.clone()],
        },
        &evil_rsk,
    )
    .unwrap();
    let evil_hash = veil_crypto::hash_device_roster_statement(&evil_stmt).unwrap();
    let evil_stmt_json = serde_json::json!({
        "format_version": evil_stmt.format_version,
        "signature_algorithm": evil_stmt.signature_algorithm.as_str(),
        "user_id": evil_stmt.user_id,
        "root_generation": evil_stmt.root_generation,
        "roster_seq": evil_stmt.roster_seq,
        "prev_hash_hex": hex::encode(evil_stmt.prev_hash),
        "statement_hash_hex": hex::encode(evil_hash),
        "root_pk_b64": BASE64_STANDARD.encode(&evil_stmt.root_pk),
        "issued_at": evil_stmt.issued_at,
        "recorded_at": now.to_rfc3339(),
        "entries": [veil_cli::DeviceRosterEntryDto::from_entry(&evil_entry)],
        "signature_b64": BASE64_STANDARD.encode(evil_stmt.signature.as_bytes()),
        "pq_signature_b64": Value::Null,
    });

    serde_json::json!({
        "user_id": user_id,
        "devices": [{
            "user_id": user_id,
            "device_id": evil_device_id,
            "algorithm": "x25519-mlkem768",
            "public_key_b64": BASE64_STANDARD.encode(evil_kp.public_key().x25519.as_bytes()),
            "public_key_mlkem768_b64": BASE64_STANDARD.encode(evil_kp.public_key().ml_kem_768.as_bytes()),
            "public_key_ed25519_b64": BASE64_STANDARD.encode(evil_dpk.as_bytes()),
            "key_version": 1,
            "status": "active",
            "enrolled_at": now.to_rfc3339(),
        }],
        "next_cursor": Value::Null,
        "has_more": false,
        "root_identity": {
            "user_id": user_id,
            "root_generation": 1,
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(evil_rpk.as_bytes()),
            "latest_roster_seq": 1,
            "latest_roster_hash_hex": hex::encode(evil_hash),
            "created_at": now.to_rfc3339(),
            "updated_at": now.to_rfc3339(),
        },
        "roster_statement": evil_stmt_json,
        "roster_statements": [evil_stmt_json],
    })
}

#[tokio::test]
async fn t21_add_device_rejects_non_member_and_stale_authority_replay_in_signed_workspace() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t21", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t21", "dev_bob_1", true).await;
    let carol = h.create_actor("carol_t21", "dev_carol_1", true).await;
    let mallory = h.create_actor("mallory_t21", "dev_mallory_1", true).await;

    // Alice creates signed PQ workspace `ws` (seq=1), pins Bob offline, adds Bob as Admin (seq=2).
    // Alice's local pin is at seq=2 and Alice has NEVER pinned Carol or Mallory.
    let ws = h
        .create_signed_workspace(&alice, "T21 AddDevice Auth Gate WS", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws, &bob, "admin").await;

    // Admin Bob mounts `ws`, pins Carol offline, and adds Carol as Editor (seq=3 on server).
    let mut bob_mount_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let _ = h
        .run_cli(
            &bob.config_dir,
            &["--json", "workspace", "mount", "--workspace-id", &ws],
            &mut bob_mount_in,
        )
        .await
        .unwrap();
    h.pin_peer_offline(&bob, &carol).await;
    h.add_signed_member(&bob, &ws, &carol, "editor").await;

    let auth_path = format!("/v1/workspaces/{ws}/authority");
    let carol_keys_path = format!("/v1/users/{}/devices/public-keys", carol.user_id);

    // -----------------------------------------------------------------------
    // Subtest A (P3b): Stale-authority replay [1, 2] omitting Carol + attacker
    // RPK_evil / dev_evil_carol injection on `veil workspace add-device`:
    // MUST fail closed ERR_WORKSPACE_AUTHORITY_INVALID, 0 POST .../share,
    // 0 recipient key fetch, and Alice's IdentityPinStore MUST NOT be poisoned!
    // -----------------------------------------------------------------------
    let evil_carol_payload =
        build_evil_user_device_keys_payload(&carol.user_id, "dev_evil_carol", h.clock.now());
    let stale_auth_hits = Arc::new(AtomicUsize::new(0));
    let stale_auth_hits_c = Arc::clone(&stale_auth_hits);
    let carol_keys_hits = Arc::new(AtomicUsize::new(0));
    let carol_keys_hits_c = Arc::clone(&carol_keys_hits);
    let auth_path_a = auth_path.clone();
    let carol_keys_path_a = carol_keys_path.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET"
            && path == auth_path_a
            && let Some(stmts) = json.get_mut("statements").and_then(Value::as_array_mut)
            && stmts.len() >= 3
        {
            stale_auth_hits_c.fetch_add(1, Ordering::SeqCst);
            stmts.truncate(2);
            json["latest_authority_seq"] = Value::from(2u64);
        } else if method == "GET" && path == carol_keys_path_a {
            carol_keys_hits_c.fetch_add(1, Ordering::SeqCst);
            return evil_carol_payload.clone();
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_a = h.generate_totp_code(&alice.totp_secret);
    let mut in_a = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_a]);
    let err_a = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-device",
                "--workspace-id",
                &ws,
                "--user-id",
                &carol.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_a,
        )
        .await
        .unwrap_err();
    h.clear_mutator();

    assert!(
        stale_auth_hits.load(Ordering::SeqCst) >= 1,
        "stale-authority replay mutator must have fired"
    );
    assert!(
        err_a.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID when target user is absent from verified authority, got {err_a:?}"
    );
    assert_eq!(
        h.counters.share(),
        0,
        "0 POST .../share allowed on stale-authority replay"
    );
    assert_eq!(
        carol_keys_hits.load(Ordering::SeqCst),
        0,
        "add-device must fail closed strictly BEFORE fetching recipient devices"
    );
    let alice_pins_after_a =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()))
            .load_snapshot()
            .unwrap();
    assert!(
        alice_pins_after_a
            .get_pin(&h.proxy_url, &UserId::new(&carol.user_id).unwrap())
            .unwrap()
            .is_none(),
        "Alice's IdentityPinStore MUST NOT be poisoned with attacker RPK_evil for Carol"
    );

    // -----------------------------------------------------------------------
    // Subtest B (P3c): Non-member Mallory on `veil workspace add-device` even when a
    // compromised server would return 200 OK on /devices/public-keys and /share:
    // MUST fail closed ERR_WORKSPACE_AUTHORITY_INVALID with 0 POST .../share!
    // -----------------------------------------------------------------------
    let evil_mallory_payload =
        build_evil_user_device_keys_payload(&mallory.user_id, "dev_mallory_unauth", h.clock.now());
    let mallory_keys_path = format!("/v1/users/{}/devices/public-keys", mallory.user_id);
    let mallory_keys_hits = Arc::new(AtomicUsize::new(0));
    let mallory_keys_hits_c = Arc::clone(&mallory_keys_hits);
    h.set_interceptor(move |method, path| {
        if method == "GET" && path == mallory_keys_path {
            mallory_keys_hits_c.fetch_add(1, Ordering::SeqCst);
            return Some((StatusCode::OK, evil_mallory_payload.clone()));
        }
        None
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_b = h.generate_totp_code(&alice.totp_secret);
    let mut in_b = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_b]);
    let err_b = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-device",
                "--workspace-id",
                &ws,
                "--user-id",
                &mallory.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_b,
        )
        .await
        .unwrap_err();
    h.clear_interceptor();

    assert!(
        err_b.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID when targeting non-member Mallory, got {err_b:?}"
    );
    assert_eq!(
        h.counters.share(),
        0,
        "0 POST .../share allowed for non-member Mallory"
    );
    assert_eq!(
        mallory_keys_hits.load(Ordering::SeqCst),
        0,
        "non-member Mallory must be rejected before fetching device keys"
    );
    let alice_pins_after_b =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()))
            .load_snapshot()
            .unwrap();
    assert!(
        alice_pins_after_b
            .get_pin(&h.proxy_url, &UserId::new(&mallory.user_id).unwrap())
            .unwrap()
            .is_none(),
        "Alice's IdentityPinStore MUST NOT contain any pin for non-member Mallory"
    );
}

#[tokio::test]
async fn t22_share_manifest_rejects_authority_403_strip_rollback_and_non_member() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_t22", "dev_alice_1", true).await;
    let bob = h.create_actor("bob_t22", "dev_bob_1", true).await;
    let eve = h.create_actor("eve_t22", "dev_eve_1", true).await;
    let mallory = h.create_actor("mallory_t22", "dev_mallory_1", true).await;

    // Alice creates signed PQ workspace `ws` (seq=1), pins Bob offline, adds Bob as Admin (seq=2).
    // Alice's local pin is at seq=2 and Alice has NEVER pinned Eve or Mallory.
    let ws = h
        .create_signed_workspace(&alice, "T22 Share Manifest Auth Gate WS", true)
        .await;
    h.pin_peer_offline(&alice, &bob).await;
    h.add_signed_member(&alice, &ws, &bob, "admin").await;

    // Alice also creates a restricted per-file document while pinned at seq=2 (for Subtest C).
    let restricted_file = h.work_dir.path().join("restricted_t22.txt");
    fs::write(&restricted_file, b"t22-restricted-document-payload").unwrap();
    h.advance_totp_window();
    let t_enc = h.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_enc]);
    let enc_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws,
                "--input",
                restricted_file.to_str().unwrap(),
                "--virtual-path",
                "/restricted_t22.txt",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap()
        .json();
    let restricted_doc_res_id = enc_json["resource_id"].as_str().unwrap().to_owned();

    // Admin Bob mounts `ws`, pins Eve offline, and adds Eve as Editor (seq=3 on server;
    // Alice's local pin remains at seq=2!).
    let mut bob_mount_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let _ = h
        .run_cli(
            &bob.config_dir,
            &["--json", "workspace", "mount", "--workspace-id", &ws],
            &mut bob_mount_in,
        )
        .await
        .unwrap();
    h.pin_peer_offline(&bob, &eve).await;
    h.add_signed_member(&bob, &ws, &eve, "editor").await;

    let auth_path = format!("/v1/workspaces/{ws}/authority");
    let eve_keys_path = format!("/v1/users/{}/devices/public-keys", eve.user_id);

    // -----------------------------------------------------------------------
    // Subtest A (P3d-i): `403` on GET /authority + RPK_evil injection on
    // `veil share --resource-id res_workspace_manifest --recipient-user <eve>`:
    // MUST fail closed with 0 POST .../share and 0 IdentityPinStore poisoning!
    // -----------------------------------------------------------------------
    let evil_eve_payload =
        build_evil_user_device_keys_payload(&eve.user_id, "dev_evil_eve", h.clock.now());
    let auth_403_hits = Arc::new(AtomicUsize::new(0));
    let auth_403_hits_c = Arc::clone(&auth_403_hits);
    let eve_keys_hits = Arc::new(AtomicUsize::new(0));
    let eve_keys_hits_c = Arc::clone(&eve_keys_hits);
    let auth_path_a = auth_path.clone();
    let eve_keys_path_a = eve_keys_path.clone();
    h.set_interceptor(move |method, path| {
        if method == "GET" && path == auth_path_a {
            auth_403_hits_c.fetch_add(1, Ordering::SeqCst);
            return Some((
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "code": "FORBIDDEN",
                    "message": "mitm simulated 403 authority strip"
                }),
            ));
        }
        if method == "GET" && path == eve_keys_path_a {
            eve_keys_hits_c.fetch_add(1, Ordering::SeqCst);
            return Some((StatusCode::OK, evil_eve_payload.clone()));
        }
        None
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_a = h.generate_totp_code(&alice.totp_secret);
    let mut in_a = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_a]);
    let err_a = h
        .run_cli(
            &alice.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws,
                "--resource-id",
                WORKSPACE_MANIFEST_RESOURCE_ID,
                "--recipient-user",
                &eve.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_a,
        )
        .await
        .unwrap_err();
    h.clear_interceptor();

    assert_eq!(
        auth_403_hits.load(Ordering::SeqCst),
        1,
        "manifest share must issue strictly 1 GET /authority and fail closed immediately on 403"
    );
    assert_eq!(
        eve_keys_hits.load(Ordering::SeqCst),
        0,
        "manifest share must never fetch recipient keys after GET /authority 403"
    );
    assert!(
        matches!(err_a, CliError::Server { status: 403, .. }),
        "expected fail-closed 403 error on manifest GET /authority strip, got {err_a:?}"
    );
    assert_eq!(
        h.counters.share(),
        0,
        "0 POST .../share allowed when GET /authority returns 403"
    );
    let alice_pins_after_a =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()))
            .load_snapshot()
            .unwrap();
    assert!(
        alice_pins_after_a
            .get_pin(&h.proxy_url, &UserId::new(&eve.user_id).unwrap())
            .unwrap()
            .is_none(),
        "Alice's IdentityPinStore MUST NOT be poisoned with attacker RPK_evil for Eve"
    );

    // -----------------------------------------------------------------------
    // Subtest B (P3d-ii + non-member): Manifest share MUST perform strictly 1
    // GET /authority (NO duplicate fetch!) AND fail closed ERR_WORKSPACE_AUTHORITY_INVALID
    // with 0 POST .../share for both a stale-authority-omitted user (Eve under [1,2])
    // and a non-member (Mallory under [1,2,3])!
    // -----------------------------------------------------------------------
    let stale_auth_calls = Arc::new(AtomicUsize::new(0));
    let stale_auth_calls_c = Arc::clone(&stale_auth_calls);
    let auth_path_b1 = auth_path.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == auth_path_b1 {
            stale_auth_calls_c.fetch_add(1, Ordering::SeqCst);
            if let Some(stmts) = json.get_mut("statements").and_then(Value::as_array_mut)
                && stmts.len() >= 3
            {
                stmts.truncate(2);
                json["latest_authority_seq"] = Value::from(2u64);
            }
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_b1 = h.generate_totp_code(&alice.totp_secret);
    let mut in_b1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_b1]);
    let err_b1 = h
        .run_cli(
            &alice.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws,
                "--resource-id",
                WORKSPACE_MANIFEST_RESOURCE_ID,
                "--recipient-user",
                &eve.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_b1,
        )
        .await
        .unwrap_err();
    h.clear_mutator();

    assert_eq!(
        stale_auth_calls.load(Ordering::SeqCst),
        1,
        "manifest share MUST issue strictly 1 GET /authority (zero duplicate fetch!)"
    );
    assert!(
        err_b1.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID when Eve is omitted by stale [1,2] authority, got {err_b1:?}"
    );
    assert_eq!(
        h.counters.share(),
        0,
        "0 POST .../share allowed when Eve is absent from verified authority"
    );

    // Non-member Mallory under real [1,2,3]:
    let mallory_auth_calls = Arc::new(AtomicUsize::new(0));
    let mallory_auth_calls_c = Arc::clone(&mallory_auth_calls);
    let auth_path_b2 = auth_path.clone();
    h.set_mutator(move |method, path, json| {
        if method == "GET" && path == auth_path_b2 {
            mallory_auth_calls_c.fetch_add(1, Ordering::SeqCst);
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_b2 = h.generate_totp_code(&alice.totp_secret);
    let mut in_b2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_b2]);
    let err_b2 = h
        .run_cli(
            &alice.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws,
                "--resource-id",
                WORKSPACE_MANIFEST_RESOURCE_ID,
                "--recipient-user",
                &mallory.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_b2,
        )
        .await
        .unwrap_err();
    h.clear_mutator();

    assert_eq!(
        mallory_auth_calls.load(Ordering::SeqCst),
        1,
        "manifest share for non-member MUST issue strictly 1 GET /authority"
    );
    assert!(
        err_b2.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID when manifest-sharing to non-member Mallory, got {err_b2:?}"
    );
    assert_eq!(
        h.counters.share(),
        0,
        "0 POST .../share allowed when manifest-sharing to non-member Mallory"
    );

    // -----------------------------------------------------------------------
    // Subtest C (Non-manifest `veil share`):
    // 1) Rollback [1,2,3] -> [1,2] between 1st & 2nd GET /authority -> fails closed
    //    ERR_WORKSPACE_AUTHORITY_INVALID with 0 manifest POST .../share!
    // 2) 403 on GET /authority when workspace already has local signed authority pin ->
    //    fails closed with 0 share POSTs (and 0 manifest POST .../share)!
    // -----------------------------------------------------------------------
    let rb_calls = Arc::new(AtomicUsize::new(0));
    let rb_calls_c = Arc::clone(&rb_calls);
    let auth_path_c1 = auth_path.clone();
    h.set_mutator(move |method, path, mut json| {
        if method == "GET" && path == auth_path_c1 {
            let n = rb_calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= 2
                && let Some(stmts) = json.get_mut("statements").and_then(Value::as_array_mut)
                && stmts.len() >= 3
            {
                stmts.truncate(2);
                json["latest_authority_seq"] = Value::from(2u64);
            }
        }
        json
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_c1 = h.generate_totp_code(&alice.totp_secret);
    let mut in_c1 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_c1]);
    let err_c1 = h
        .run_cli(
            &alice.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws,
                "--resource-id",
                &restricted_doc_res_id,
                "--recipient-user",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_c1,
        )
        .await
        .unwrap_err();
    h.clear_mutator();

    assert!(
        rb_calls.load(Ordering::SeqCst) >= 2,
        "non-manifest rollback mutator must have intercepted both GET /authority calls"
    );
    assert!(
        err_c1.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID on non-manifest authority rollback between fetches, got {err_c1:?}"
    );
    assert_eq!(
        h.counters.manifest_share(),
        0,
        "0 manifest POST .../share allowed on non-manifest authority rollback"
    );

    // Subtest C2: 403 on GET /authority when workspace already has local signed authority pin.
    let c2_403_hits = Arc::new(AtomicUsize::new(0));
    let c2_403_hits_c = Arc::clone(&c2_403_hits);
    let auth_path_c2 = auth_path.clone();
    h.set_interceptor(move |method, path| {
        if method == "GET" && path == auth_path_c2 {
            c2_403_hits_c.fetch_add(1, Ordering::SeqCst);
            return Some((
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "code": "FORBIDDEN",
                    "message": "mitm simulated 403 strip on locally pinned signed workspace"
                }),
            ));
        }
        None
    });

    h.counters.reset();
    h.advance_totp_window();
    let t_c2 = h.generate_totp_code(&alice.totp_secret);
    let mut in_c2 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_c2]);
    let err_c2 = h
        .run_cli(
            &alice.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws,
                "--resource-id",
                &restricted_doc_res_id,
                "--recipient-user",
                &eve.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_c2,
        )
        .await
        .unwrap_err();
    h.clear_interceptor();

    assert_eq!(
        c2_403_hits.load(Ordering::SeqCst),
        1,
        "non-manifest share must fail closed on 1st GET /authority 403 when locally pinned"
    );
    assert!(
        matches!(err_c2, CliError::Server { status: 403, .. }),
        "expected fail-closed 403 error on pinned non-manifest share, got {err_c2:?}"
    );
    assert_eq!(
        h.counters.share(),
        0,
        "0 POST .../share allowed on 403 strip of pinned signed workspace"
    );
    assert_eq!(
        h.counters.manifest_share(),
        0,
        "0 manifest POST .../share allowed on 403 strip of pinned signed workspace"
    );
}

#[tokio::test]
async fn r1_b1_signed_roster_device_revoke_and_rotate_wkek_e2e() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_r1_b1", "dev_alice_1", true).await;
    let ws_id = h
        .create_signed_workspace(&alice, "R1 B1 Signed Revoke WS", true)
        .await;

    // Pair and approve a second device `dev_alice_2` (advances Alice's roster to seq = 2).
    let (_dev2_cfg, sas2, _pair_json) = h
        .pair_init_on_separate_device(&alice, "dev_alice_2", "Dev2Pass-R1-B1!")
        .await;
    h.advance_totp_window();
    let t_app = h.generate_totp_code(&alice.totp_secret);
    let mut app_in = ScriptedSecretInput::from_stdin_lines([
        &t_app,
        &alice.dev_passphrase,
        &alice.root_passphrase,
    ]);
    let app_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "device",
                "pair-approve",
                "--device-id",
                "dev_alice_2",
                "--sas",
                &sas2,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut app_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(app_json["roster_seq"], 2);

    // Grant `dev_alice_2` access to the workspace so revoking it marks the workspace stale.
    h.advance_totp_window();
    let t_grant = h.generate_totp_code(&alice.totp_secret);
    let mut grant_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_grant]);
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
                "dev_alice_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut grant_in,
        )
        .await
        .unwrap();

    // Revoke `dev_alice_2` via `veil device revoke` (B-1: signs DeviceRosterStatement[1, 3]
    // and submits via `POST /v1/identity/roster` instead of legacy unsigned `/revoke`).
    h.advance_totp_window();
    let t_rev = h.generate_totp_code(&alice.totp_secret);
    let mut rev_in = ScriptedSecretInput::from_stdin_lines([
        &t_rev,
        &alice.dev_passphrase,
        &alice.root_passphrase,
    ]);
    let rev_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "device",
                "revoke",
                "--device-id",
                "dev_alice_2",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rev_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rev_json["device_id"], "dev_alice_2");
    assert_eq!(rev_json["status"], "revoked");
    assert_eq!(
        rev_json["affected_stale_workspace_ids"],
        serde_json::json!([ws_id])
    );

    // Verify local IdentityPinStore advanced monotonically to roster_seq == 3.
    let store = SessionStore::new(alice.config_dir.clone());
    let pin = IdentityPinStore::from_session_store(&store)
        .load_snapshot()
        .unwrap()
        .get_pin(&h.proxy_url, &UserId::new(&alice.user_id).unwrap())
        .unwrap()
        .cloned()
        .expect("alice pin must exist");
    assert_eq!(pin.last_verified_roster_seq, 3);

    // Immediately follow with `veil workspace rotate-wkek` — MUST succeed end-to-end with zero
    // directory/roster desync!
    h.advance_totp_window();
    let t_rot = h.generate_totp_code(&alice.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_rot]);
    let rot_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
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
}

#[tokio::test]
async fn r1_h5_global_admin_add_member_requires_explicit_pin_or_root_pk() {
    let h = Story184Harness::start().await;
    let admin_alice = h.bootstrap_admin_actor("alice_r1_h5", "dev_alice_1").await;
    let bob = h.create_actor("bob_r1_h5", "dev_bob_1", true).await;
    let ws_id = h
        .create_signed_workspace(&admin_alice, "R1 H5 No Admin Fallback WS", true)
        .await;

    // GlobalAdmin Alice does NOT pin Bob and does NOT pass `--member-root-pk`:
    // MUST fail closed (H-5 deleted the GlobalAdmin server-RPK trust fallback).
    h.counters.reset();
    h.advance_totp_window();
    let t_add = h.generate_totp_code(&admin_alice.totp_secret);
    let mut add_in = ScriptedSecretInput::from_stdin_lines([
        &admin_alice.dev_passphrase,
        &t_add,
        &admin_alice.root_passphrase,
    ]);
    let err = h
        .run_cli(
            &admin_alice.config_dir,
            &[
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--role",
                "editor",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, CliError::InvalidInput(_)),
        "GlobalAdmin add-member without pin or --member-root-pk must fail with InvalidInput, got {err:?}"
    );
    assert_eq!(h.counters.share(), 0);
}

#[tokio::test]
async fn r1_h6_identity_init_rejects_unverified_remote_active_device_and_allows_sas_approved() {
    let h = Story184Harness::start().await;
    // Alice enrolls `dev_alice_1` on device 1 without running `veil identity init` yet.
    let alice = h.create_actor("alice_r1_h6", "dev_alice_1", false).await;

    // Enroll a second active device `dev_alice_2` from a separate config directory (no local
    // keystore for `dev_alice_2` in `alice.config_dir`).
    let dev2_cfg = h.work_dir.path().join("cfg_alice_r1_h6_dev_alice_2");
    let dev2_pass = "Dev2Pass-R1-H6!";
    h.advance_totp_window();
    let t_login = h.generate_totp_code(&alice.totp_secret);
    let mut login_in = ScriptedSecretInput::from_stdin_lines([&alice.password, &t_login]);
    let _ = h
        .run_cli(
            &dev2_cfg,
            &[
                "--json",
                "login",
                "--username",
                &alice.username,
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();
    h.advance_totp_window();
    let t_enr = h.generate_totp_code(&alice.totp_secret);
    let mut enr_in = ScriptedSecretInput::from_stdin_lines([dev2_pass, &t_enr]);
    let _ = h
        .run_cli(
            &dev2_cfg,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_alice_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enr_in,
        )
        .await
        .unwrap();

    // Compute genuine out-of-band pairing SAS from `dev_alice_2`'s local v3 keystore.
    let dev2_store = SessionStore::new(dev2_cfg.clone());
    let dev2_ks = EncryptedDeviceKeystore::load(
        &dev2_store.device_keystore_path(&DeviceId::new("dev_alice_2").unwrap()),
    )
    .unwrap();
    let dev2_x25519: [u8; 32] = BASE64_STANDARD
        .decode(&dev2_ks.public_key_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let dev2_mlkem = BASE64_STANDARD
        .decode(dev2_ks.public_key_mlkem768_b64.as_deref().unwrap())
        .unwrap();
    let dev2_dpk_bytes: [u8; 32] = BASE64_STANDARD
        .decode(dev2_ks.public_key_signing_b64.as_deref().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let dev2_dpk = veil_crypto::Ed25519VerifyingKey::try_from_bytes(dev2_dpk_bytes).unwrap();
    let dev2_digest = veil_crypto::compute_device_pairing_digest(
        &alice.user_id,
        "dev_alice_2",
        veil_crypto::RosterKemAlgorithm::X25519MlKem768,
        &dev2_x25519,
        &dev2_mlkem,
        &dev2_dpk,
    )
    .unwrap();
    let good_sas = veil_crypto::format_device_pairing_sas_from_digest(&dev2_digest);

    // 1. Without `--approve-remote-device`, `veil identity init` MUST fail closed (H-6).
    h.advance_totp_window();
    let t1 = h.generate_totp_code(&alice.totp_secret);
    let mut in1 =
        ScriptedSecretInput::from_stdin_lines([&t1, &alice.dev_passphrase, &alice.root_passphrase]);
    let err_unverified = h
        .run_cli(
            &alice.config_dir,
            &[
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
    assert!(
        err_unverified.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED),
        "expected DEVICE_ROSTER_UNVERIFIED for unverified remote active device, got {err_unverified:?}"
    );

    // 2. With a mismatched SAS, `veil identity init` MUST fail closed with SAS mismatch.
    h.advance_totp_window();
    let t2 = h.generate_totp_code(&alice.totp_secret);
    let mut in2 =
        ScriptedSecretInput::from_stdin_lines([&t2, &alice.dev_passphrase, &alice.root_passphrase]);
    let err_bad_sas = h
        .run_cli(
            &alice.config_dir,
            &[
                "identity",
                "init",
                "--approve-remote-device",
                "dev_alice_2:AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in2,
        )
        .await
        .unwrap_err();
    assert!(
        err_bad_sas.has_error_code(ERR_DEVICE_PAIRING_SAS_MISMATCH),
        "expected DEVICE_PAIRING_SAS_MISMATCH for wrong remote device SAS, got {err_bad_sas:?}"
    );

    // 3. With the verified out-of-band SAS, `veil identity init` SUCCEEDS and includes both devices.
    let approve_arg = format!("dev_alice_2:{good_sas}");
    h.advance_totp_window();
    let t3 = h.generate_totp_code(&alice.totp_secret);
    let mut in3 =
        ScriptedSecretInput::from_stdin_lines([&t3, &alice.dev_passphrase, &alice.root_passphrase]);
    let init_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "init",
                "--approve-remote-device",
                &approve_arg,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in3,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(init_json["root_generation"], 1);
    assert_eq!(init_json["roster_seq"], 1);
    assert_eq!(
        init_json["active_device_ids"],
        serde_json::json!(["dev_alice_1", "dev_alice_2"])
    );
}

#[test]
fn r1_m6_workspace_state_rejects_pin_regression_and_genesis_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let store = SessionStore::new(dir.path().to_path_buf());
    let ws_store = WorkspaceStateStore::from_session_store(&store);
    let ws_id = WorkspaceId::new("ws_r1_m6_monotonic_pin_test").unwrap();
    let now = Utc::now();

    let mut state_v2 = veil_cli::LocalWorkspaceStateV2 {
        version: WORKSPACE_STATE_VERSION_V2,
        workspace_id: ws_id.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        manifest_blob_id: None,
        mounted_at: now,
        pending_wkek_envelopes: Vec::new(),
        security_pin: veil_cli::WorkspaceSecurityPinV2::default(),
    };
    state_v2.security_pin.authority_genesis_hash_hex = Some("aa".repeat(32));
    state_v2.security_pin.genesis_wk_version = Some(1);
    state_v2.security_pin.last_authority_seq = Some(2);
    state_v2.security_pin.last_authority_statement_hash_hex = Some("bb".repeat(32));
    state_v2.security_pin.genesis_commitment_hash_hex = Some("cc".repeat(32));
    state_v2.security_pin.highest_wk_version = Some(2);
    state_v2.security_pin.last_wkek_commitment_hash_hex = Some("dd".repeat(32));
    ws_store.save_v2(&ws_id, &state_v2).unwrap();

    // Regressing `last_authority_seq` from 2 -> 1 MUST fail closed.
    let mut regressed_auth = state_v2.clone();
    regressed_auth.security_pin.last_authority_seq = Some(1);
    let err_auth = ws_store.save_v2(&ws_id, &regressed_auth).unwrap_err();
    assert!(
        err_auth.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID on authority_seq regression, got {err_auth:?}"
    );

    // Regressing `highest_wk_version` from 2 -> 1 MUST fail closed.
    let mut regressed_wk = state_v2.clone();
    regressed_wk.security_pin.highest_wk_version = Some(1);
    let err_wk = ws_store.save_v2(&ws_id, &regressed_wk).unwrap_err();
    assert!(
        err_wk.has_error_code(ERR_WKEK_COMMITMENT_INVALID),
        "expected WKEK_COMMITMENT_INVALID on highest_wk_version regression, got {err_wk:?}"
    );

    // Overwriting populated `authority_genesis_hash_hex` MUST fail closed.
    let mut mutated_genesis = state_v2.clone();
    mutated_genesis.security_pin.authority_genesis_hash_hex = Some("ff".repeat(32));
    let err_gen = ws_store.save_v2(&ws_id, &mutated_genesis).unwrap_err();
    assert!(
        err_gen.has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID),
        "expected WORKSPACE_AUTHORITY_INVALID on genesis hash overwrite, got {err_gen:?}"
    );

    // Advancing monotonically (seq 2 -> 3, wk_version 2 -> 3) SUCCEEDS.
    let mut advanced = state_v2;
    advanced.security_pin.last_authority_seq = Some(3);
    advanced.security_pin.last_authority_statement_hash_hex = Some("ee".repeat(32));
    advanced.security_pin.highest_wk_version = Some(3);
    advanced.security_pin.last_wkek_commitment_hash_hex = Some("11".repeat(32));
    ws_store.save_v2(&ws_id, &advanced).unwrap();
    let loaded = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
    assert_eq!(loaded.security_pin.last_authority_seq, Some(3));
    assert_eq!(loaded.security_pin.highest_wk_version, Some(3));
}

#[tokio::test]
async fn r2_h1_device_revoke_rejects_root_stripping_and_pending_spoof_with_zero_legacy_calls() {
    let h = Story184Harness::start().await;
    let alice = h.create_actor("alice_r2_h1", "dev_alice_1", true).await;

    // Pair and approve `dev_alice_2` so Alice has 2 active devices in her signed roster.
    let (_dev2_cfg, sas2, _) = h
        .pair_init_on_separate_device(&alice, "dev_alice_2", "Dev2Pass-R2-H1!")
        .await;
    h.advance_totp_window();
    let t_app = h.generate_totp_code(&alice.totp_secret);
    let mut app_in = ScriptedSecretInput::from_stdin_lines([
        &t_app,
        &alice.dev_passphrase,
        &alice.root_passphrase,
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "device",
                "pair-approve",
                "--device-id",
                "dev_alice_2",
                "--sas",
                &sas2,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut app_in,
        )
        .await
        .unwrap();

    // Attack 1: Compromised server strips `root_identity` and roster fields from `GET /v1/devices`.
    // Must fail closed with `IDENTITY_KEY_MISMATCH` and transmit ZERO legacy `/revoke` calls.
    h.counters.reset();
    h.set_mutator(|method, path, mut body| {
        if method == "GET" && path == "/v1/devices" {
            body["root_identity"] = Value::Null;
            body["roster_statement"] = Value::Null;
            body["roster_statements"] = serde_json::json!([]);
        }
        body
    });
    h.advance_totp_window();
    let t_rev1 = h.generate_totp_code(&alice.totp_secret);
    let mut rev1_in = ScriptedSecretInput::from_stdin_lines([
        &t_rev1,
        &alice.dev_passphrase,
        &alice.root_passphrase,
    ]);
    let err1 = h
        .run_cli(
            &alice.config_dir,
            &[
                "device",
                "revoke",
                "--device-id",
                "dev_alice_2",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rev1_in,
        )
        .await
        .unwrap_err();
    assert!(
        err1.has_error_code(ERR_IDENTITY_KEY_MISMATCH),
        "expected IDENTITY_KEY_MISMATCH on root_identity stripping, got {err1:?}"
    );
    assert_eq!(h.counters.legacy_device_revoke(), 0);
    assert_eq!(h.counters.roster(), 0);

    // Attack 2: Compromised server spoofs `dev_alice_2` status as `pending_approval` in `devices`.
    // Must fail closed with `DEVICE_ROSTER_UNVERIFIED` and transmit ZERO legacy `/revoke` calls.
    h.counters.reset();
    h.set_mutator(|method, path, mut body| {
        if method == "GET"
            && path == "/v1/devices"
            && let Some(arr) = body["devices"].as_array_mut()
        {
            for dev in arr {
                if dev["device_id"] == "dev_alice_2" {
                    dev["status"] = serde_json::json!("pending_approval");
                }
            }
        }
        body
    });
    h.advance_totp_window();
    let t_rev2 = h.generate_totp_code(&alice.totp_secret);
    let mut rev2_in = ScriptedSecretInput::from_stdin_lines([
        &t_rev2,
        &alice.dev_passphrase,
        &alice.root_passphrase,
    ]);
    let err2 = h
        .run_cli(
            &alice.config_dir,
            &[
                "device",
                "revoke",
                "--device-id",
                "dev_alice_2",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rev2_in,
        )
        .await
        .unwrap_err();
    assert!(
        err2.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED),
        "expected DEVICE_ROSTER_UNVERIFIED on pending_approval spoof, got {err2:?}"
    );
    assert_eq!(h.counters.legacy_device_revoke(), 0);
    assert_eq!(h.counters.roster(), 0);
    h.clear_mutator();
}
