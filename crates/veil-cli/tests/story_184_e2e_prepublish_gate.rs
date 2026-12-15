//! ADR-005 Story 3 (GitHub Issue #184) — Opaque-Box E2E CLI Pre-Publish Verification Gate Suite (F21 CLI).
//!
//! Exercises the real in-process `veil-server` (`require_device_pop: true`), real blind storage
//! (`NextcloudSyncBackend`), and an in-process Axum `CompromisedServerProxy` with atomic
//! request counters & full recorded request log asserting `0` `POST .../envelopes`,
//! `0` `POST .../share`, `0` `POST /v1/keys/rotate`, `0` `POST .../authority`, and `0` new blobs
//! whenever the ADR-005 §3.2.3 Pre-Publish Verification Gate aborts.
//!
//! Tier map (17 tests):
//! - Tier 1 (`t1_*`): 5 happy-path tests (F21 CLI)
//! - Tier 2 (`t2_*`): 6 adversarial MITM / Path A vs Path B tests (F21 CLI)
//! - Tier 3 (`t3_*`): 4 pairwise integration tests (`T3-19`, `T3-22`, `T3-24`, `T3-27`)
//! - Tier 4 (`t4_*`): 2 flagship multi-actor workloads (`T4-02`, `T4-05` + `T4-11` + `T4-12`)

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
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, CliError, CommitResourceBlobRequestDto, DeviceRosterStatementDto,
    DeviceRosterStatementInputDto, ERR_DEVICE_ROSTER_EQUIVOCATION, ERR_DEVICE_ROSTER_ROLLBACK,
    ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH, ERR_MANIFEST_ROLLBACK_DETECTED,
    ERR_PQ_HYBRID_KEM_REQUIRED, ERR_WKEK_COMMITMENT_INVALID,
    ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED, ERR_WORKSPACE_AUTHORITY_INVALID,
    EncryptedAccountRootKeystore, EncryptedDeviceKeystore, IdentityPinStore, ScriptedSecretInput,
    SecretText, SessionStore, VeilApiClient, WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceStateStore,
    run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    Ed25519SigningKey, EncryptedWorkspaceManifest, KdfParams, MemoryLockPolicy, PayloadKey,
    PurgeRegistry, RosterDeviceStatus, UnsignedDeviceRosterStatement, WorkspaceManifest,
    WrappedWorkspaceKeyLink, generate_symmetric_key, hash_device_roster_statement,
    sign_device_roster_statement,
};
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
                "expected valid JSON on stdout, got `{err}`.\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

type ResponseMutator = Arc<dyn Fn(&str, &str, Value) -> Value + Send + Sync>;
type RecordedRequestLog = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

#[derive(Clone, Default)]
#[allow(clippy::struct_field_names)]
struct ProxyCounters {
    post_envelopes: Arc<AtomicUsize>,
    post_rotate: Arc<AtomicUsize>,
    post_share: Arc<AtomicUsize>,
    post_authority: Arc<AtomicUsize>,
    post_wkek_commitment: Arc<AtomicUsize>,
}

impl ProxyCounters {
    fn reset(&self) {
        self.post_envelopes.store(0, Ordering::SeqCst);
        self.post_rotate.store(0, Ordering::SeqCst);
        self.post_share.store(0, Ordering::SeqCst);
        self.post_authority.store(0, Ordering::SeqCst);
        self.post_wkek_commitment.store(0, Ordering::SeqCst);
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

    fn authority(&self) -> usize {
        self.post_authority.load(Ordering::SeqCst)
    }

    fn wkek_commitment(&self) -> usize {
        self.post_wkek_commitment.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct MitmProxyState {
    upstream_base_url: String,
    http: reqwest::Client,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    recorded_requests: RecordedRequestLog,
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
        } else if path_only.ends_with("/authority") {
            state.counters.post_authority.fetch_add(1, Ordering::SeqCst);
        } else if path_only.ends_with("/wkek-commitment") {
            state
                .counters
                .post_wkek_commitment
                .fetch_add(1, Ordering::SeqCst);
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
    state.recorded_requests.lock().unwrap().push((
        method.as_str().to_owned(),
        path_only.clone(),
        body_bytes.to_vec(),
    ));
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
}

struct GateHarness {
    server_url: String,
    proxy_url: String,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    recorded_requests: RecordedRequestLog,
    sync_root: TempDir,
    work_dir: TempDir,
    clock: Arc<TestClock>,
    fast_kdf: KdfParams,
}

impl GateHarness {
    async fn start() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "6b".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.totp_encryption_key = SecretBytes32::new([0x6b; 32]);
        cfg.using_dev_totp_key = false;
        cfg.admin_bootstrap_token = Some(veil_server::SecretString::new(
            "story-184-gate-bootstrap-token-32b".to_owned(),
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
        let recorded_requests: RecordedRequestLog = Arc::new(Mutex::new(Vec::new()));
        let proxy_state = MitmProxyState {
            upstream_base_url: server_url.clone(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            counters: counters.clone(),
            mutator: mutator.clone(),
            recorded_requests: recorded_requests.clone(),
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
            recorded_requests,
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

    fn clear_recorded(&self) {
        self.counters.reset();
        self.recorded_requests.lock().unwrap().clear();
    }

    fn assert_zero_mutations_recorded(&self) {
        assert_eq!(
            self.counters.envelopes(),
            0,
            "must emit 0 POST .../envelopes"
        );
        assert_eq!(self.counters.share(), 0, "must emit 0 POST .../share");
        assert_eq!(
            self.counters.rotate(),
            0,
            "must emit 0 POST /v1/keys/rotate"
        );
        assert_eq!(
            self.counters.authority(),
            0,
            "must emit 0 POST .../authority"
        );
        assert_eq!(
            self.counters.wkek_commitment(),
            0,
            "must emit 0 POST .../wkek-commitment"
        );
        let reqs = self.recorded_requests.lock().unwrap();
        assert!(
            !reqs.is_empty(),
            "aborted operation must have traversed the proxy (non-empty recorded_requests)"
        );
        assert!(
            !reqs.iter().any(|(m, p, _)| m == "POST"
                && (p.ends_with("/envelopes")
                    || p.ends_with("/share")
                    || p == "/v1/keys/rotate"
                    || p.ends_with("/authority")
                    || p.ends_with("/wkek-commitment"))),
            "recorded_requests must contain zero envelope/share/rotate/authority/wkek-commitment mutations"
        );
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

    async fn run_cli(
        &self,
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
        let enr_totp = self.totp_code(&totp_secret);
        let mut enr_in = ScriptedSecretInput::from_stdin_lines([&dev_passphrase, &enr_totp]);
        let mut enr_args = vec![
            "--json",
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if classical_only {
            enr_args.push("--classical-only");
        }
        let _ = self
            .run_cli(&config_dir, &enr_args, &mut enr_in)
            .await
            .unwrap();

        let root_pk_b64 = if init_identity {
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
            Some(
                init_json["root_public_key_b64"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        } else {
            None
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
        }
    }

    async fn create_actor(&self, username: &str, device_id: &str) -> TestActor {
        self.create_actor_opts(username, device_id, true, false)
            .await
    }

    async fn create_signed_workspace(
        &self,
        owner: &TestActor,
        name: &str,
        require_pq: bool,
    ) -> String {
        self.advance_totp();
        let totp = self.totp_code(&owner.totp_secret);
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
        let out = self
            .run_cli(&owner.config_dir, &args, &mut inp)
            .await
            .unwrap()
            .json();
        out["workspace_id"].as_str().unwrap().to_owned()
    }

    async fn add_member(&self, owner: &TestActor, ws_id: &str, member: &TestActor, role: &str) {
        self.advance_totp();
        let totp = self.totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            &owner.dev_passphrase,
            &totp,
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

    async fn pair_and_approve_second_device(
        &self,
        actor: &TestActor,
        new_device_id: &str,
        new_dev_pass: &str,
    ) -> PathBuf {
        let dev2_cfg = self
            .work_dir
            .path()
            .join(format!("cfg_{}_{new_device_id}", actor.username));
        self.advance_totp();
        let login_t = self.totp_code(&actor.totp_secret);
        let mut login_in = ScriptedSecretInput::from_stdin_lines([&actor.password, &login_t]);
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

        self.advance_totp();
        let pair_t = self.totp_code(&actor.totp_secret);
        let mut pair_in = ScriptedSecretInput::from_stdin_lines([new_dev_pass, &pair_t]);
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
                &mut pair_in,
            )
            .await
            .unwrap()
            .json();
        let sas = pair_json["pairing_sas"].as_str().unwrap().to_owned();

        self.advance_totp();
        let app_t = self.totp_code(&actor.totp_secret);
        let mut app_in = ScriptedSecretInput::from_stdin_lines([
            &app_t,
            &actor.dev_passphrase,
            &actor.root_passphrase,
        ]);
        let _ = self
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
            .unwrap();
        dev2_cfg
    }

    async fn revoke_device_via_signed_roster(&self, actor: &TestActor, revoke_dev_id: &str) {
        let store = SessionStore::new(actor.config_dir.clone());
        let sess = store.load_for_server(&self.proxy_url).unwrap();
        let mut api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock());
        let ks = EncryptedDeviceKeystore::load(
            &store.device_keystore_path(&DeviceId::new(&actor.device_id).unwrap()),
        )
        .unwrap();
        let reg = PurgeRegistry::new();
        let dpop = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(DeviceId::new(&actor.device_id).unwrap(), dpop.clone());
        let devices = api.list_all_devices(&sess.access_token).await.unwrap();
        let prev_stmt = devices.roster_statement.unwrap().to_statement().unwrap();
        let prev_hash = hash_device_roster_statement(&prev_stmt).unwrap();
        let now_ts = self.clock.now().timestamp();
        let mut next_entries = prev_stmt.entries.clone();
        for entry in &mut next_entries {
            if entry.device_id == revoke_dev_id {
                entry.status = RosterDeviceStatus::Revoked;
                entry.revoked_at = Some(now_ts.max(entry.enrolled_at));
            }
        }
        let root_ks = EncryptedAccountRootKeystore::load(
            &store.root_keystore_path(&UserId::new(&actor.user_id).unwrap()),
        )
        .unwrap();
        let rev_stmt = root_ks
            .with_unlocked_signing_key(
                &SecretText::new(&actor.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |rsk| {
                    Ok(sign_device_roster_statement(
                        UnsignedDeviceRosterStatement {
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
        self.advance_totp();
        let step_code = self.totp_code(&actor.totp_secret);
        let step_resp = api
            .totp_verify(&sess.access_token, &SecretText::new(&step_code))
            .await
            .unwrap();
        let _ = api
            .append_device_roster(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &DeviceRosterStatementInputDto::from_statement(&rev_stmt),
            )
            .await
            .unwrap();
        dpop.purge_now();
    }

    async fn encrypt_doc(
        &self,
        actor: &TestActor,
        ws_id: &str,
        filename: &str,
        contents: &[u8],
        extra: &[&str],
    ) -> Result<CliRunOutput, CliError> {
        let src = self.work_dir.path().join(filename);
        fs::write(&src, contents).unwrap();
        let vpath = format!("/{filename}");
        self.advance_totp();
        let totp = self.totp_code(&actor.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([&actor.dev_passphrase, &totp]);
        let mut args = vec![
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
        ];
        args.extend_from_slice(extra);
        self.run_cli(&actor.config_dir, &args, &mut inp).await
    }

    async fn update_doc(
        &self,
        actor: &TestActor,
        ws_id: &str,
        resource_id: &str,
        filename: &str,
        contents: &[u8],
    ) -> Result<CliRunOutput, CliError> {
        let src = self.work_dir.path().join(filename);
        fs::write(&src, contents).unwrap();
        self.advance_totp();
        let totp = self.totp_code(&actor.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([&actor.dev_passphrase, &totp]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "update",
                "--workspace-id",
                ws_id,
                "--resource-id",
                resource_id,
                "--input",
                src.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }

    async fn status_ws(&self, actor: &TestActor, ws_id: &str) -> Result<CliRunOutput, CliError> {
        self.advance_totp();
        let totp = self.totp_code(&actor.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([&actor.dev_passphrase, &totp]);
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

    async fn forge_v2_manifest_key_chain(&self, actor: &TestActor, ws_id: &str) -> Vec<u8> {
        let store = SessionStore::new(actor.config_dir.clone());
        let sess = store.load_for_server(&self.proxy_url).unwrap();
        let mut api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock());
        let ks = EncryptedDeviceKeystore::load(
            &store.device_keystore_path(&DeviceId::new(&actor.device_id).unwrap()),
        )
        .unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(DeviceId::new(&actor.device_id).unwrap(), kp.clone());
        self.advance_totp();
        let step_code = self.totp_code(&actor.totp_secret);
        let step_resp = api
            .totp_verify(&sess.access_token, &SecretText::new(&step_code))
            .await
            .unwrap();
        let ws_core = WorkspaceId::new(ws_id).unwrap();
        let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let dev_id = DeviceId::new(&actor.device_id).unwrap();
        let exch = api
            .create_exchange_session(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &manifest_res,
                &dev_id,
                None,
            )
            .await
            .unwrap();
        let retrieved = api
            .retrieve_key_envelopes(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &manifest_res,
                &dev_id,
                exch.exchange_session_id,
                &exch.retrieval_nonce,
                None,
            )
            .await
            .unwrap();
        let env = veil_cli::envelope_codec::find_active_device_envelope(
            &retrieved.envelopes,
            &actor.device_id,
            2,
        )
        .unwrap();
        let (real_wkek2, cipher2) = kp
            .with_lock(|k| {
                veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                    env,
                    k,
                    ws_id,
                    &actor.device_id,
                    2,
                    MemoryLockPolicy::BestEffort,
                )
            })
            .unwrap();
        kp.purge_now();

        let crypto_ws = ws_core.to_crypto_id().unwrap();
        let fake_wkek1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let fake_link =
            WrappedWorkspaceKeyLink::wrap(&fake_wkek1, &real_wkek2, ws_id, 1, 2, cipher2).unwrap();
        let now_ts = self.clock.now();
        let mut forged =
            WorkspaceManifest::new(crypto_ws.clone(), "Forged Chain", 2, now_ts, now_ts).unwrap();
        forged.record_wkek_link(fake_link).unwrap();
        let pk2 = PayloadKey::from_secret_buffer(real_wkek2).unwrap();
        EncryptedWorkspaceManifest::seal(
            &crypto_ws,
            &forged,
            cipher2,
            &pk2,
            veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }

    async fn commit_forged_v2_manifest_key_chain(&self, actor: &TestActor, ws_id: &str) {
        let store = SessionStore::new(actor.config_dir.clone());
        let sess = store.load_for_server(&self.proxy_url).unwrap();
        let mut api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock());
        let dev_id = DeviceId::new(&actor.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(dev_id.clone(), kp.clone());
        self.advance_totp();
        let step_code = self.totp_code(&actor.totp_secret);
        let step_resp = api
            .totp_verify(&sess.access_token, &SecretText::new(&step_code))
            .await
            .unwrap();
        let ws_core = WorkspaceId::new(ws_id).unwrap();
        let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let exch = api
            .create_exchange_session(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &manifest_res,
                &dev_id,
                None,
            )
            .await
            .unwrap();
        let retrieved = api
            .retrieve_key_envelopes(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &manifest_res,
                &dev_id,
                exch.exchange_session_id,
                &exch.retrieval_nonce,
                None,
            )
            .await
            .unwrap();
        let env = veil_cli::envelope_codec::find_active_device_envelope(
            &retrieved.envelopes,
            &actor.device_id,
            2,
        )
        .unwrap();
        let (real_wkek2, cipher2) = kp
            .with_lock(|k| {
                veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                    env,
                    k,
                    ws_id,
                    &actor.device_id,
                    2,
                    MemoryLockPolicy::BestEffort,
                )
            })
            .unwrap();

        let crypto_ws = ws_core.to_crypto_id().unwrap();
        let fake_wkek1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let fake_link =
            WrappedWorkspaceKeyLink::wrap(&fake_wkek1, &real_wkek2, ws_id, 1, 2, cipher2).unwrap();
        let now_ts = self.clock.now();
        let old_rev = retrieved.current_revision.unwrap();
        let old_sha_hex = retrieved.current_blob_sha256_hex.as_deref().unwrap();
        let prev_sha: [u8; 32] = hex::decode(old_sha_hex).unwrap().try_into().unwrap();
        let new_rev = old_rev + 1;
        let mut forged =
            WorkspaceManifest::new(crypto_ws.clone(), "Forged Chain", 2, now_ts, now_ts).unwrap();
        forged.revision = new_rev;
        forged.record_wkek_link(fake_link).unwrap();
        let pk2 = PayloadKey::from_secret_buffer(real_wkek2).unwrap();
        let forged_bytes = EncryptedWorkspaceManifest::seal(
            &crypto_ws,
            &forged,
            cipher2,
            &pk2,
            veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        let forged_blob_name = veil_crypto::OpaqueBlobName::random();
        let manifest_path = self
            .sync_root
            .path()
            .join("Veil")
            .join(ws_id)
            .join(forged_blob_name.as_str());
        fs::write(&manifest_path, &forged_bytes).unwrap();
        let coords = veil_cli::commitment::resolve_caller_commitment_signer_coords(
            &api, &store, &sess, &ws_core, &dev_id, None, now_ts,
        )
        .await
        .unwrap()
        .unwrap();
        let signed = veil_cli::commitment::build_signed_blob_commitment(
            &kp,
            &ws_core,
            &manifest_res,
            2,
            new_rev,
            forged_blob_name.as_str(),
            veil_cli::commitment::sha256_bytes(&forged_bytes),
            prev_sha,
            &sess.user_id,
            &dev_id,
            coords,
        )
        .unwrap();
        let commit_req = CommitResourceBlobRequestDto::signed(
            &retrieved.current_blob_id,
            2,
            Some(old_sha_hex.to_owned()),
            Some(old_rev),
            &signed,
        );
        api.commit_resource_blob(
            &sess.access_token,
            Some(&step_resp.step_up_token),
            &ws_core,
            &manifest_res,
            &commit_req,
        )
        .await
        .unwrap();
        kp.purge_now();
    }
}

// ============================================================================
// TIER 1 — HAPPY PATH (5 tests: F21 CLI)
// ============================================================================

#[tokio::test]
async fn t1_f21_cli_encrypt_and_update_pass_prepublish_gate_on_verified_active_epoch() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t1_1", "dev_alice_g1").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Active Epoch Gate", false)
        .await;

    h.clear_recorded();
    let enc = h
        .encrypt_doc(&alice, &ws_id, "plan.txt", b"initial plan payload", &[])
        .await
        .unwrap()
        .json();
    assert!(
        h.counters.envelopes() >= 1,
        "positive control: honest encrypt must record POST .../envelopes via proxy"
    );
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();
    assert_eq!(enc["wk_version"], json!(1));

    h.clear_recorded();
    let upd = h
        .update_doc(
            &alice,
            &ws_id,
            &res_id,
            "plan_v2.txt",
            b"updated plan payload v2",
        )
        .await
        .unwrap()
        .json();
    assert!(
        h.counters.envelopes() >= 1 || h.counters.rotate() >= 1,
        "positive control: honest update must record mutation via proxy"
    );
    assert_eq!(upd["new_key_version"], json!(2));

    let out_file = h.work_dir.path().join("opened_plan.txt");
    h.advance_totp();
    let totp = h.totp_code(&alice.totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &totp]);
    let opened = h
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
                out_file.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(opened["key_version"], json!(2));
    assert_eq!(fs::read(&out_file).unwrap(), b"updated plan payload v2");
}

#[tokio::test]
async fn t1_f21_cli_workspace_rotate_wkek_and_rotate_all_emit_verified_commitments() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t1_2", "dev_alice_g2").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Rotate Commit WS", false)
        .await;

    let _ = h
        .encrypt_doc(&alice, &ws_id, "team1.txt", b"team doc 1", &[])
        .await
        .unwrap();

    // Rotate WKEK v1 -> v2 (emits chained WkekEpochCommitment[2])
    h.clear_recorded();
    h.advance_totp();
    let t1 = h.totp_code(&alice.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t1]);
    let rot_json = h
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
            &mut rot_in,
        )
        .await
        .unwrap()
        .json();
    assert!(
        h.counters.rotate() >= 1,
        "positive control: honest rotate-wkek must record POST /v1/keys/rotate via proxy"
    );
    assert_eq!(rot_json["previous_wk_version"], json!(1));
    assert_eq!(rot_json["new_wk_version"], json!(2));

    // Rotate-all re-wraps team-pool doc under epoch 2
    h.clear_recorded();
    h.advance_totp();
    let t2 = h.totp_code(&alice.totp_secret);
    let mut rall_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t2]);
    let rall_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rall_in,
        )
        .await
        .unwrap()
        .json();
    assert!(
        h.counters.rotate() >= 1,
        "positive control: honest rotate-all must record POST /v1/keys/rotate via proxy"
    );
    assert_eq!(rall_json["wk_version"], json!(2));
    assert_eq!(rall_json["rotated_documents"], json!(1));

    // Subsequent encrypt adopts epoch 2 cleanly
    h.clear_recorded();
    let enc2 = h
        .encrypt_doc(&alice, &ws_id, "team2.txt", b"team doc 2", &[])
        .await
        .unwrap()
        .json();
    assert!(
        h.counters.envelopes() >= 1,
        "positive control: honest post-rotation encrypt must record POST .../envelopes via proxy"
    );
    assert_eq!(enc2["wk_version"], json!(2));

    let st = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st["wk_version"], json!(2));
    assert_eq!(st["wkek_commitment_verified"], json!(true));
}

#[tokio::test]
async fn t1_f21_cli_strict_pq_epoch_verified_via_signed_wrap_posture_independently_of_server_flag()
{
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t1_3", "dev_alice_g3").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Strict PQ Signed", false)
        .await;

    // Upgrade to strict_pq_hybrid epoch via rotate-wkek --require-pq (global server flag is false!)
    h.advance_totp();
    let t1 = h.totp_code(&alice.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t1]);
    let _ = h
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
        .unwrap();

    // Proxy flips unsigned all_active_envelopes_pq_hybrid to false -> client trusts signed wrap_posture == strict_pq_hybrid!
    let flipped = Arc::new(AtomicUsize::new(0));
    let flipped_c = Arc::clone(&flipped);
    h.set_mutator(move |method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            flipped_c.fetch_add(1, Ordering::SeqCst);
            body["all_active_envelopes_pq_hybrid"] = json!(false);
        }
        body
    });

    let enc = h
        .encrypt_doc(
            &alice,
            &ws_id,
            "pq_doc.txt",
            b"strict pq verified via commitment",
            &["--require-pq"],
        )
        .await
        .unwrap()
        .json();
    assert!(flipped.load(Ordering::SeqCst) >= 1);
    assert_eq!(enc["wk_version"], json!(2));
    h.clear_mutator();
}

#[tokio::test]
async fn t1_f21_cli_path_b_stale_workspace_allows_historical_read_only_open_and_list() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t1_4", "dev_alice_g4").await;
    let admin = h.create_actor("admin_g_t1_4", "dev_admin_g4_1").await;
    let editor = h.create_actor("editor_g_t1_4", "dev_editor_g4").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Path B ReadOnly WS", false)
        .await;
    h.clear_recorded();
    h.add_member(&alice, &ws_id, &admin, "admin").await;
    assert!(
        h.counters.authority() >= 1,
        "positive control: honest add-member must record POST .../authority via proxy"
    );
    assert!(
        h.counters.share() >= 1,
        "positive control: honest add-member must record POST .../share via proxy"
    );
    h.add_member(&alice, &ws_id, &editor, "editor").await;

    // Editor pins v1 baseline
    let _ = h.status_ws(&editor, &ws_id).await.unwrap();
    let doc_v1 = h
        .encrypt_doc(&alice, &ws_id, "v1_doc.txt", b"epoch 1 doc", &[])
        .await
        .unwrap()
        .json();
    let res_id = doc_v1["resource_id"].as_str().unwrap().to_owned();

    // Admin pairs 2nd device dev_admin_g4_2, rotates WKEK to v2 using dev_admin_g4_2, then revokes dev_admin_g4_2
    let dev2_pass = "DevPass-Admin2-G4!";
    let dev2_cfg = h
        .pair_and_approve_second_device(&admin, "dev_admin_g4_2", dev2_pass)
        .await;
    h.clear_recorded();
    h.advance_totp();
    let ad_t = h.totp_code(&admin.totp_secret);
    let mut ad_in = ScriptedSecretInput::from_stdin_lines([&admin.dev_passphrase, &ad_t]);
    let _ = h
        .run_cli(
            &admin.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--target-device-id",
                "dev_admin_g4_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in,
        )
        .await
        .unwrap();
    assert!(
        h.counters.share() >= 1,
        "positive control: honest add-device must record POST .../share via proxy"
    );

    h.advance_totp();
    let rot_t = h.totp_code(&admin.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([dev2_pass, &rot_t]);
    let _ = h
        .run_cli(
            &dev2_cfg,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_admin_g4_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap();
    h.revoke_device_via_signed_roster(&admin, "dev_admin_g4_2")
        .await;

    // Editor Path B: `list` and `open --inspect-only` SUCCEED via /historical-signers + key_chain
    h.advance_totp();
    let l_t = h.totp_code(&editor.totp_secret);
    let mut l_in = ScriptedSecretInput::from_stdin_lines([&editor.dev_passphrase, &l_t]);
    let list_json = h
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
            &mut l_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(list_json["entries"].as_array().unwrap().len(), 1);

    h.advance_totp();
    let o_t = h.totp_code(&editor.totp_secret);
    let mut o_in = ScriptedSecretInput::from_stdin_lines([&editor.dev_passphrase, &o_t]);
    let open_json = h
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
            &mut o_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(open_json["plaintext_bytes"], json!(b"epoch 1 doc".len()));

    // Editor write (`encrypt`) fails closed with 0 POST .../envelopes!
    h.clear_recorded();
    let enc_err = h
        .encrypt_doc(&editor, &ws_id, "blocked_stale.txt", b"blocked", &[])
        .await
        .unwrap_err();
    assert!(
        enc_err.has_error_code("WKEK_EPOCH_STALE")
            || enc_err.has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.assert_zero_mutations_recorded();
}

#[tokio::test]
async fn t1_f21_cli_path_b_offline_owner_recovers_stale_revoked_signer_epoch_with_confirmation() {
    let h = GateHarness::start().await;
    let owner = h.create_actor("owner_g_t1_5", "dev_owner_g5").await;
    let admin = h.create_actor("admin_g_t1_5", "dev_admin_g5").await;
    let ws_id = h
        .create_signed_workspace(&owner, "Offline Owner Confirm", false)
        .await;
    h.add_member(&owner, &ws_id, &admin, "admin").await;

    // Owner pins v1 baseline then goes offline
    let _ = h.status_ws(&owner, &ws_id).await.unwrap();

    // Admin rotates to v2 and then revokes dev_admin_g5
    h.advance_totp();
    let ad_t = h.totp_code(&admin.totp_secret);
    let mut ad_in = ScriptedSecretInput::from_stdin_lines([&admin.dev_passphrase, &ad_t]);
    let _ = h
        .run_cli(
            &admin.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in,
        )
        .await
        .unwrap();
    h.revoke_device_via_signed_roster(&admin, &admin.device_id)
        .await;

    // Owner confirms with --confirm-revoked-signer -> stderr names revoked device & mints active WKEK(3)
    h.advance_totp();
    let own_t = h.totp_code(&owner.totp_secret);
    let mut own_in = ScriptedSecretInput::from_stdin_lines([&owner.dev_passphrase, &own_t]);
    let out = h
        .run_cli(
            &owner.config_dir,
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
            &mut own_in,
        )
        .await
        .unwrap();
    assert!(
        out.stderr.contains("now-revoked device") && out.stderr.contains(&admin.device_id),
        "expected explicit revoked-device warning on stderr, got: {}",
        out.stderr
    );
    let j = out.json();
    assert_eq!(j["previous_wk_version"], json!(2));
    assert_eq!(j["new_wk_version"], json!(3));
    assert_eq!(j["wkek_epoch_status"], json!("active"));
}

// ============================================================================
// TIER 2 — ADVERSARIAL MITM & BOUNDARY TESTS (6 tests: F21 CLI)
// ============================================================================

#[tokio::test]
async fn t2_f21_cli_forged_wkek_fails_hkdf_key_confirmation_with_zero_envelopes_posted() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t2_1", "dev_alice_g21").await;
    let bob = h.create_actor("bob_g_t2_1", "dev_bob_g21").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Forged WKEK WS", false)
        .await;
    let enc0 = h
        .encrypt_doc(&alice, &ws_id, "seed.txt", b"seed doc", &[])
        .await
        .unwrap()
        .json();
    let res_id = enc0["resource_id"].as_str().unwrap().to_owned();

    // Substitute attacker-wrapped WKEK_evil ciphertext (re-wrapping evil WKEK to Alice's real device key!)
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_ks = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let reg = PurgeRegistry::new();
    let alice_kp = reg.register_secret(
        alice_ks
            .unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    let evil_wkek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let ws_id_clone = ws_id.clone();
    let alice_uid_clone = alice.user_id.clone();
    let alice_dev_id = alice.device_id.clone();
    let evil_env = alice_kp
        .with_lock(|kp| {
            let recipient_pk = veil_cli::RecipientDevicePublicKey::Hybrid(Box::new(
                kp.hybrid_public_key().unwrap().clone(),
            ));
            Ok::<_, veil_crypto::CryptoError>(
                veil_cli::envelope_codec::wrap_workspace_key_for_server(
                    &evil_wkek,
                    &ws_id_clone,
                    &alice_uid_clone,
                    &alice_dev_id,
                    veil_crypto::CipherSuite::Aes256Gcm,
                    1,
                    &recipient_pk,
                    true,
                )
                .unwrap(),
            )
        })
        .unwrap();
    alice_kp.purge_now();

    let blobs_before = h.count_workspace_blobs(&ws_id);
    h.clear_recorded();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && let Some(arr) = body.get_mut("envelopes").and_then(Value::as_array_mut)
        {
            for env in arr {
                env["ephemeral_public_key_b64"] = json!(evil_env.ephemeral_public_key_b64);
                env["kem_ciphertext_b64"] = json!(evil_env.kem_ciphertext_b64);
                env["nonce_b64"] = json!(evil_env.nonce_b64);
                env["wrapped_key_ciphertext_b64"] = json!(evil_env.wrapped_key_ciphertext_b64);
                env["integrity_tag_b64"] = json!(evil_env.integrity_tag_b64);
                env["aad_context_b64"] = json!(evil_env.aad_context_b64);
            }
        }
        body
    });

    // 1. encrypt -> WKEK_COMMITMENT_INVALID
    assert!(
        h.encrypt_doc(&alice, &ws_id, "evil_enc.txt", b"secret", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    // 2. update -> WKEK_COMMITMENT_INVALID
    assert!(
        h.update_doc(&alice, &ws_id, &res_id, "evil_upd.txt", b"secret2")
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    // 3. workspace add-member -> WKEK_COMMITMENT_INVALID
    h.advance_totp();
    let t_add = h.totp_code(&alice.totp_secret);
    let mut add_in = ScriptedSecretInput::from_stdin_lines([
        &alice.dev_passphrase,
        &t_add,
        &alice.root_passphrase,
    ]);
    let e_add = h
        .run_cli(
            &alice.config_dir,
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
                "--member-root-pk",
                bob.root_pk_b64.as_deref().unwrap(),
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_in,
        )
        .await
        .unwrap_err();
    assert!(e_add.has_error_code(ERR_WKEK_COMMITMENT_INVALID));

    // 4. workspace rotate-all -> WKEK_COMMITMENT_INVALID
    h.advance_totp();
    let t_ra = h.totp_code(&alice.totp_secret);
    let mut ra_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_ra]);
    let e_ra = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ra_in,
        )
        .await
        .unwrap_err();
    assert!(e_ra.has_error_code(ERR_WKEK_COMMITMENT_INVALID));

    h.assert_zero_mutations_recorded();
    assert_eq!(h.count_workspace_blobs(&ws_id), blobs_before);
    h.clear_mutator();
}

#[tokio::test]
async fn t2_f21_cli_revoked_device_forged_active_epoch_rejected_with_zero_envelopes_posted() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t2_2", "dev_alice_g22").await;
    let admin = h.create_actor("admin_g_t2_2", "dev_admin_g22").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Forged Active Revoked", false)
        .await;
    h.add_member(&alice, &ws_id, &admin, "admin").await;

    let enc0 = h
        .encrypt_doc(&alice, &ws_id, "v1_base.txt", b"base", &[])
        .await
        .unwrap()
        .json();
    let res_id = enc0["resource_id"].as_str().unwrap().to_owned();

    // Admin rotates to v2 then revokes dev_admin_g22
    h.advance_totp();
    let ad_t = h.totp_code(&admin.totp_secret);
    let mut ad_in = ScriptedSecretInput::from_stdin_lines([&admin.dev_passphrase, &ad_t]);
    let _ = h
        .run_cli(
            &admin.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in,
        )
        .await
        .unwrap();
    h.revoke_device_via_signed_roster(&admin, &admin.device_id)
        .await;

    // MITM rewrites wkek_epoch_status from "stale" to "active"
    let blobs_before = h.count_workspace_blobs(&ws_id);
    h.clear_recorded();
    h.set_mutator(|method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            body["wkek_epoch_status"] = json!("active");
        }
        body
    });

    assert!(
        h.encrypt_doc(&alice, &ws_id, "forged_act_enc.txt", b"blocked", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    assert!(
        h.update_doc(&alice, &ws_id, &res_id, "forged_act_upd.txt", b"blocked2")
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.assert_zero_mutations_recorded();
    assert_eq!(h.count_workspace_blobs(&ws_id), blobs_before);
    h.clear_mutator();
}

#[tokio::test]
async fn t2_f21_cli_tampered_authority_chain_or_commitment_authority_hash_mismatch_zero_envelopes()
{
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t2_3", "dev_alice_g23").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Tampered Auth WS", false)
        .await;
    let blobs_before = h.count_workspace_blobs(&ws_id);

    // (a) Tamper WorkspaceAuthorityStatement signature
    h.clear_recorded();
    h.set_mutator(|method, path, mut body| {
        if method == "GET"
            && path.ends_with("/authority")
            && let Some(stmts) = body.get_mut("statements").and_then(Value::as_array_mut)
        {
            for s in stmts {
                s["signature_b64"] = Value::String(BASE64_STANDARD.encode([0x11u8; 64]));
            }
        }
        body
    });
    assert!(
        h.encrypt_doc(&alice, &ws_id, "tamper_auth.txt", b"blocked", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // (b) Tamper wkek_commitment.authority_statement_hash_hex
    h.clear_recorded();
    h.set_mutator(|method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && let Some(comm) = body
                .get_mut("wkek_commitment")
                .and_then(Value::as_object_mut)
        {
            comm.insert(
                "authority_statement_hash_hex".to_owned(),
                Value::String("cc".repeat(32)),
            );
        }
        body
    });
    assert!(
        h.encrypt_doc(&alice, &ws_id, "tamper_comm.txt", b"blocked", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.assert_zero_mutations_recorded();
    assert_eq!(h.count_workspace_blobs(&ws_id), blobs_before);
    h.clear_mutator();
}

#[tokio::test]
async fn t2_f21_cli_stale_revoked_signer_broken_key_chain_fails_closed_even_with_confirmation() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t2_4", "dev_alice_g24").await;
    let bob = h.create_actor("bob_g_t2_4", "dev_bob_g24").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Broken KeyChain WS", false)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let enc0 = h
        .encrypt_doc(&alice, &ws_id, "v1_chain.txt", b"v1 doc", &[])
        .await
        .unwrap()
        .json();
    let res_id = enc0["resource_id"].as_str().unwrap().to_owned();
    let _ = h.status_ws(&alice, &ws_id).await.unwrap();

    // Bob rotates to v2 and revokes dev_bob_g24
    h.advance_totp();
    let bob_t = h.totp_code(&bob.totp_secret);
    let mut bob_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &bob_t]);
    let rot = h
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
            &mut bob_in,
        )
        .await
        .unwrap()
        .json();
    let v2_blob_id = rot["new_manifest_blob_id"].as_str().unwrap().to_owned();
    let _ = &v2_blob_id;
    // Compromised active signer Bob commits a valid BlobFreshnessCommitment over a forged v2
    // manifest whose `key_chain` wraps fake_wkek1 != pinned WKEK(1), THEN revokes dev_bob_g24.
    // Story 4's BlobFreshnessCommitment passes, and Story 3's Path B key_chain defense MUST still
    // catch the fabricated WKEK(1) link with `WKEK_COMMITMENT_INVALID`!
    h.commit_forged_v2_manifest_key_chain(&bob, &ws_id).await;
    h.revoke_device_via_signed_roster(&bob, &bob.device_id)
        .await;

    h.clear_recorded();

    // 1. `veil open` fails closed WKEK_COMMITMENT_INVALID
    h.advance_totp();
    let o_t = h.totp_code(&alice.totp_secret);
    let mut o_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &o_t]);
    let e_open = h
        .run_cli(
            &alice.config_dir,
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
            &mut o_in,
        )
        .await
        .unwrap_err();
    assert!(e_open.has_error_code(ERR_WKEK_COMMITMENT_INVALID));

    // 2. `veil workspace rotate-wkek --confirm-revoked-signer` STILL fails closed WKEK_COMMITMENT_INVALID!
    h.advance_totp();
    let r_t = h.totp_code(&alice.totp_secret);
    let mut r_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &r_t]);
    let e_rot = h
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
            &mut r_in,
        )
        .await
        .unwrap_err();
    assert!(e_rot.has_error_code(ERR_WKEK_COMMITMENT_INVALID));
    h.assert_zero_mutations_recorded();
}

#[tokio::test]
async fn t2_f21_cli_stale_revoked_signer_rotate_wkek_aborts_without_explicit_confirmation() {
    let h = GateHarness::start().await;
    let owner = h.create_actor("owner_g_t2_5", "dev_owner_g25").await;
    let admin = h.create_actor("admin_g_t2_5", "dev_admin_g25").await;
    let ws_id = h
        .create_signed_workspace(&owner, "No Confirm Abort", false)
        .await;
    h.add_member(&owner, &ws_id, &admin, "admin").await;
    let _ = h.status_ws(&owner, &ws_id).await.unwrap();

    h.advance_totp();
    let ad_t = h.totp_code(&admin.totp_secret);
    let mut ad_in = ScriptedSecretInput::from_stdin_lines([&admin.dev_passphrase, &ad_t]);
    let _ = h
        .run_cli(
            &admin.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in,
        )
        .await
        .unwrap();
    h.revoke_device_via_signed_roster(&admin, &admin.device_id)
        .await;

    let blobs_before = h.count_workspace_blobs(&ws_id);
    h.clear_recorded();
    h.advance_totp();
    let own_t = h.totp_code(&owner.totp_secret);
    let mut own_in = ScriptedSecretInput::from_stdin_lines([&owner.dev_passphrase, &own_t]);
    let err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut own_in,
        )
        .await
        .unwrap_err();
    assert!(err.has_error_code(ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED));
    h.assert_zero_mutations_recorded();
    assert_eq!(h.count_workspace_blobs(&ws_id), blobs_before);
}

#[tokio::test]
async fn t2_f21_cli_tampered_manifest_ciphertext_or_downgraded_wrap_posture_zero_envelopes() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_g_t2_6", "dev_alice_g26").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Manifest Cipher & Posture", false)
        .await;
    let st = h.status_ws(&alice, &ws_id).await.unwrap().json();
    let manifest_blob_id = st["manifest_blob_id"].as_str().unwrap().to_owned();
    let manifest_path = h
        .sync_root
        .path()
        .join("Veil")
        .join(&ws_id)
        .join(&manifest_blob_id);
    let orig_bytes = fs::read(&manifest_path).unwrap();

    // (a) Flip a byte inside committed manifest blob ciphertext -> ADR-005 §3.5.3 pre-decryption
    //     SHA-256 verification fails closed with MANIFEST_ROLLBACK_DETECTED before any envelope POST
    let mut tampered = orig_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x5A;
    fs::write(&manifest_path, &tampered).unwrap();

    h.clear_recorded();
    let e_aead = h
        .encrypt_doc(&alice, &ws_id, "tampered_man.txt", b"secret", &[])
        .await
        .unwrap_err();
    assert!(
        e_aead.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "expected pre-decryption MANIFEST_ROLLBACK_DETECTED on tampered committed manifest, got {e_aead:?}"
    );
    h.assert_zero_mutations_recorded();

    // Restore honest manifest
    fs::write(&manifest_path, &orig_bytes).unwrap();

    // (b) Mixed-classical workspace + proxy spoofs all_active_envelopes_pq_hybrid=true on `encrypt --require-pq`
    //     -> fails closed PQ_HYBRID_KEM_REQUIRED with 0 envelopes!
    h.clear_recorded();
    h.set_mutator(|method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            body["all_active_envelopes_pq_hybrid"] = json!(true);
        }
        body
    });
    let e_pq = h
        .encrypt_doc(
            &alice,
            &ws_id,
            "spoofed_pq.txt",
            b"secret",
            &["--require-pq"],
        )
        .await
        .unwrap_err();
    assert!(e_pq.has_error_code(ERR_PQ_HYBRID_KEM_REQUIRED));
    h.assert_zero_mutations_recorded();
    h.clear_mutator();
}

// ============================================================================
// TIER 3 — PAIRWISE INTEGRATION TESTS (4 tests: T3-19, T3-22, T3-24, T3-27)
// ============================================================================

#[tokio::test]
async fn t3_19_f19_f12_workspace_authority_precedence_blocks_tofu_ambush() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_t3_19", "dev_alice_t319").await;
    let bob = h.create_actor("bob_t3_19", "dev_bob_t319").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Auth Over TOFU", false)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;
    // Alice rotates WKEK to v2 (device-signed by dev_alice_t319) so Bob's first gate check
    // MUST fetch Alice's device roster via GET /v1/users/{alice}/devices/public-keys!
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

    // Verify Bob has NO prior pin for Alice yet
    let bob_pins = IdentityPinStore::from_session_store(&SessionStore::new(bob.config_dir.clone()));
    assert!(
        bob_pins
            .get_pin(&h.proxy_url, &UserId::new(&alice.user_id).unwrap())
            .unwrap()
            .is_none()
    );

    // Rogue proxy tries to ambush Bob with attacker RPK_evil + attacker-signed roster for Alice
    // across BOTH /historical-signers/{alice}/roster AND /users/{alice}/devices/public-keys!
    let evil_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let evil_rpk_b64 = BASE64_STANDARD.encode(evil_rsk.verifying_key().unwrap().as_bytes());
    let evil_stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: h.clock.now().timestamp(),
            entries: vec![],
        },
        &evil_rsk,
    )
    .unwrap();
    let evil_hash_hex = hex::encode(hash_device_roster_statement(&evil_stmt).unwrap());
    let evil_in = DeviceRosterStatementInputDto::from_statement(&evil_stmt);

    let alice_uid = alice.user_id.clone();
    h.clear_recorded();
    h.set_mutator(move |method, path, mut body| {
        if method == "GET" && path.contains(&format!("/historical-signers/{alice_uid}/roster")) {
            if let Some(stmts) = body.get_mut("statements").and_then(Value::as_array_mut) {
                for s in stmts {
                    s["root_pk_b64"] = Value::String(evil_rpk_b64.clone());
                    s["issued_at"] = json!(evil_in.issued_at);
                    s["entries"] = json!([]);
                    s["signature_b64"] = Value::String(evil_in.signature_b64.clone());
                    s["statement_hash_hex"] = Value::String(evil_hash_hex.clone());
                }
            }
        }
        if method == "GET" && path.contains(&format!("/v1/users/{alice_uid}/devices/public-keys")) {
            if let Some(ri) = body.get_mut("root_identity").and_then(Value::as_object_mut) {
                ri.insert(
                    "root_public_key_b64".to_owned(),
                    Value::String(evil_rpk_b64.clone()),
                );
            }
            if let Some(rs) = body
                .get_mut("roster_statement")
                .and_then(Value::as_object_mut)
            {
                rs.insert(
                    "root_pk_b64".to_owned(),
                    Value::String(evil_rpk_b64.clone()),
                );
                rs.insert("issued_at".to_owned(), json!(evil_in.issued_at));
                rs.insert("entries".to_owned(), json!([]));
                rs.insert(
                    "signature_b64".to_owned(),
                    Value::String(evil_in.signature_b64.clone()),
                );
                rs.insert(
                    "statement_hash_hex".to_owned(),
                    Value::String(evil_hash_hex.clone()),
                );
            }
        }
        body
    });

    // Bob attempts encrypt -> MUST reject TOFU ambush via WorkspaceAuthorityStatement precedence!
    let err = h
        .encrypt_doc(&bob, &ws_id, "ambush.txt", b"secret", &[])
        .await
        .unwrap_err();
    assert!(
        err.has_error_code(ERR_IDENTITY_KEY_MISMATCH),
        "expected IDENTITY_KEY_MISMATCH on TOFU ambush, got {err:?}"
    );
    h.assert_zero_mutations_recorded();

    // Bob's pin for Alice must NEVER be poisoned with evil_rpk_b64!
    if let Some(pin) = bob_pins
        .get_pin(&h.proxy_url, &UserId::new(&alice.user_id).unwrap())
        .unwrap()
    {
        assert_eq!(pin.root_public_key_b64, alice.root_pk_b64.unwrap());
    }
    h.clear_mutator();
}

#[tokio::test]
async fn t3_22_f21_f12_f13_same_epoch_add_member_ok_but_forged_wkek_and_revoked_active_zero_envelopes()
 {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_t3_22", "dev_alice_t322").await;
    let bob = h.create_actor("bob_t3_22", "dev_bob_t322").await;
    let carol = h.create_actor("carol_t3_22", "dev_carol_t322").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Same Epoch AddMember", false)
        .await;

    // CC-12: Same-epoch add-member advances authority_seq 1 -> 2 while wk_version remains 1
    h.add_member(&alice, &ws_id, &bob, "admin").await;
    let st = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st["authority_seq"], json!(2));
    assert_eq!(st["wk_version"], json!(1));
    assert_eq!(st["wkek_commitment_verified"], json!(true));

    // Path A write passes cleanly at (authority_seq=2, wk_version=1)
    let _ = h
        .encrypt_doc(&bob, &ws_id, "same_epoch.txt", b"same epoch ok", &[])
        .await
        .unwrap();

    // Forged WKEK commitment aborts with 0 envelopes / 0 shares
    h.clear_recorded();
    h.set_mutator(|method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && let Some(comm) = body
                .get_mut("wkek_commitment")
                .and_then(Value::as_object_mut)
        {
            comm.insert(
                "wkek_key_commitment_hex".to_owned(),
                Value::String("99".repeat(32)),
            );
        }
        body
    });
    assert!(
        h.encrypt_doc(&alice, &ws_id, "forged_22.txt", b"no", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // Bob rotates to v2 & revokes dev_bob_t322; MITM lies active -> Carol add-member & encrypt abort with 0 envelopes/shares!
    h.advance_totp();
    let bob_t = h.totp_code(&bob.totp_secret);
    let mut bob_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &bob_t]);
    let _ = h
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
            &mut bob_in,
        )
        .await
        .unwrap();
    h.revoke_device_via_signed_roster(&bob, &bob.device_id)
        .await;

    h.clear_recorded();
    h.set_mutator(|method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            body["wkek_epoch_status"] = json!("active");
        }
        body
    });
    assert!(
        h.encrypt_doc(&alice, &ws_id, "revoked_22.txt", b"no", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.advance_totp();
    let t_add = h.totp_code(&alice.totp_secret);
    let mut add_in = ScriptedSecretInput::from_stdin_lines([
        &alice.dev_passphrase,
        &t_add,
        &alice.root_passphrase,
    ]);
    let e_add = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &carol.user_id,
                "--role",
                "viewer",
                "--member-root-pk",
                carol.root_pk_b64.as_deref().unwrap(),
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_in,
        )
        .await
        .unwrap_err();
    assert!(e_add.has_error_code(ERR_WKEK_COMMITMENT_INVALID));
    h.assert_zero_mutations_recorded();
    h.clear_mutator();
}

#[tokio::test]
async fn t3_24_f21_f16_server_independent_wrap_posture_rejects_spoofed_pq_flag() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_t3_24", "dev_alice_t324").await;
    let classical_bob = h
        .create_actor("bob_classic_t3_24", "dev_bob_classic_24")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "PQ Posture Independence", false)
        .await;

    // (a) Mixed workspace where proxy spoofs all_active_envelopes_pq_hybrid=true still fails PQ_HYBRID_KEM_REQUIRED on --require-pq
    h.clear_recorded();
    h.set_mutator(|method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            body["all_active_envelopes_pq_hybrid"] = json!(true);
        }
        body
    });
    let err = h
        .encrypt_doc(&alice, &ws_id, "mix_spoof.txt", b"no", &["--require-pq"])
        .await
        .unwrap_err();
    assert!(err.has_error_code(ERR_PQ_HYBRID_KEM_REQUIRED));
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // (b) Upgrade to strict_pq_hybrid via rotate-wkek --require-pq
    h.advance_totp();
    let r_t = h.totp_code(&alice.totp_secret);
    let mut r_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &r_t]);
    let _ = h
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
            &mut r_in,
        )
        .await
        .unwrap();

    // Server-side manifest /share rejects classical X25519 wrap with 400 PQ_HYBRID_KEM_REQUIRED even with global flag false
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let sess = alice_store.load_for_server(&h.proxy_url).unwrap();
    let mut api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let ks = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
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
    let dummy_wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let classical_x25519 = veil_crypto::X25519PublicKey::from_bytes([0x71u8; 32]);
    let classical_env = veil_cli::envelope_codec::wrap_workspace_key_for_server(
        &dummy_wkek,
        &ws_id,
        &alice.user_id,
        &alice.device_id,
        veil_crypto::CipherSuite::Aes256Gcm,
        2,
        &veil_cli::RecipientDevicePublicKey::Classical(classical_x25519),
        false,
    )
    .unwrap();
    let _ = classical_bob;
    let share_err = api
        .share_resource_envelopes(
            &sess.access_token,
            Some(&step.step_up_token),
            &WorkspaceId::new(&ws_id).unwrap(),
            &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
            &DeviceId::new(&alice.device_id).unwrap(),
            &[classical_env],
        )
        .await
        .unwrap_err();
    dpop.purge_now();
    assert_eq!(share_err.http_status(), Some(400), "got {share_err:?}");
    assert!(
        share_err.has_error_code(ERR_PQ_HYBRID_KEM_REQUIRED),
        "expected PQ_HYBRID_KEM_REQUIRED, got {share_err:?}"
    );

    // Client-side encrypt --require-pq STILL succeeds even if proxy spoofs all_active_envelopes_pq_hybrid=false!
    h.set_mutator(|method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            body["all_active_envelopes_pq_hybrid"] = json!(false);
        }
        body
    });
    let ok_enc = h
        .encrypt_doc(&alice, &ws_id, "strict_ok.txt", b"ok", &["--require-pq"])
        .await
        .unwrap()
        .json();
    assert_eq!(ok_enc["wk_version"], json!(2));
    h.clear_mutator();
}

#[tokio::test]
async fn t3_27_f21_f22_all_five_cli_write_paths_enforce_prepublish_gate_zero_envelopes() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_t3_27", "dev_alice_t327").await;
    let bob = h.create_actor("bob_t3_27", "dev_bob_t327").await;
    let ws_id = h
        .create_signed_workspace(&alice, "All Five CLI Writes", false)
        .await;
    let _dev2_cfg = h
        .pair_and_approve_second_device(&alice, "dev_alice_t327_2", "DevPass-A2-27!")
        .await;
    let doc0 = h
        .encrypt_doc(&alice, &ws_id, "doc0_27.txt", b"seed", &[])
        .await
        .unwrap()
        .json();
    let res_id = doc0["resource_id"].as_str().unwrap().to_owned();

    let blobs_before = h.count_workspace_blobs(&ws_id);
    h.clear_recorded();
    h.set_mutator(|method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && let Some(comm) = body
                .get_mut("wkek_commitment")
                .and_then(Value::as_object_mut)
        {
            comm.insert(
                "wkek_key_commitment_hex".to_owned(),
                Value::String("77".repeat(32)),
            );
        }
        body
    });

    // 1. encrypt
    assert!(
        h.encrypt_doc(&alice, &ws_id, "p1.txt", b"p1", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    // 2. update
    assert!(
        h.update_doc(&alice, &ws_id, &res_id, "p2.txt", b"p2")
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    // 3. workspace add-member
    h.advance_totp();
    let t3 = h.totp_code(&alice.totp_secret);
    let mut in3 =
        ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t3, &alice.root_passphrase]);
    assert!(
        h.run_cli(
            &alice.config_dir,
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
                "--member-root-pk",
                bob.root_pk_b64.as_deref().unwrap(),
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in3,
        )
        .await
        .unwrap_err()
        .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    // 4. workspace add-device
    h.advance_totp();
    let t4 = h.totp_code(&alice.totp_secret);
    let mut in4 = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t4]);
    assert!(
        h.run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--target-device-id",
                "dev_alice_t327_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in4,
        )
        .await
        .unwrap_err()
        .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    // 5a. workspace rotate-wkek
    h.advance_totp();
    let t5a = h.totp_code(&alice.totp_secret);
    let mut in5a = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t5a]);
    assert!(
        h.run_cli(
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
            &mut in5a,
        )
        .await
        .unwrap_err()
        .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    // 5b. workspace rotate-all
    h.advance_totp();
    let t5b = h.totp_code(&alice.totp_secret);
    let mut in5b = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t5b]);
    assert!(
        h.run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in5b,
        )
        .await
        .unwrap_err()
        .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );

    h.assert_zero_mutations_recorded();
    assert_eq!(h.count_workspace_blobs(&ws_id), blobs_before);
    h.clear_mutator();
}

// ============================================================================
// TIER 4 — FLAGSHIP MULTI-ACTOR CLI WORKLOADS (2 tests: T4-02, T4-05/11/12)
// ============================================================================

#[tokio::test]
async fn t4_02_cli_offline_owner_stale_epoch_recovery_via_key_chain_and_forged_chain_reject() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_t4_02", "dev_alice_t402").await;
    let dan = h.create_actor("dan_t4_02", "dev_dan_t402_1").await;
    let bob = h.create_actor("bob_t4_02", "dev_bob_t402").await;
    let carol = h.create_actor("carol_t4_02", "dev_carol_t402").await;

    let ws_id = h
        .create_signed_workspace(&alice, "Offline Recovery Flagship", false)
        .await;
    h.add_member(&alice, &ws_id, &dan, "admin").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;
    h.add_member(&alice, &ws_id, &carol, "viewer").await;

    // Alice encrypts v1 doc & pins v1 baseline, then goes offline
    let v1_doc = h
        .encrypt_doc(&alice, &ws_id, "v1_team.txt", b"v1 confidential memo", &[])
        .await
        .unwrap()
        .json();
    let v1_res_id = v1_doc["resource_id"].as_str().unwrap().to_owned();
    let _ = h.status_ws(&alice, &ws_id).await.unwrap();

    // Dan pairs dev_dan_t402_2, grants it workspace access, removes Carol + rotates to v2 via dev_dan_t402_2
    let dan2_pass = "DevPass-Dan2-T402!";
    let dan2_cfg = h
        .pair_and_approve_second_device(&dan, "dev_dan_t402_2", dan2_pass)
        .await;
    h.advance_totp();
    let ad_t = h.totp_code(&dan.totp_secret);
    let mut ad_in = ScriptedSecretInput::from_stdin_lines([&dan.dev_passphrase, &ad_t]);
    let _ = h
        .run_cli(
            &dan.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--target-device-id",
                "dev_dan_t402_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in,
        )
        .await
        .unwrap();

    // Copy Dan's root keystore to dan2_cfg so dev_dan_t402_2 can sign authority removal of Carol
    let dan_store = SessionStore::new(dan.config_dir.clone());
    let dan2_store = SessionStore::new(dan2_cfg.clone());
    let dan_uid = UserId::new(&dan.user_id).unwrap();
    let dan_rks =
        EncryptedAccountRootKeystore::load(&dan_store.root_keystore_path(&dan_uid)).unwrap();
    dan_rks
        .save(&dan2_store.root_keystore_path(&dan_uid))
        .unwrap();

    h.advance_totp();
    let rm_t = h.totp_code(&dan.totp_secret);
    let mut rm_in = ScriptedSecretInput::from_stdin_lines([dan2_pass, &rm_t, &dan.root_passphrase]);
    let rot_v2 = h
        .run_cli(
            &dan2_cfg,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_dan_t402_2",
                "--remove-member",
                &carol.user_id,
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rm_in,
        )
        .await
        .unwrap()
        .json();
    let v2_blob_id = rot_v2["new_manifest_blob_id"].as_str().unwrap().to_owned();

    // Dan's dev_dan_t402_2 is stolen and revoked via signed roster -> epoch 2 stale!
    h.revoke_device_via_signed_roster(&dan, "dev_dan_t402_2")
        .await;

    let manifest_path = h
        .sync_root
        .path()
        .join("Veil")
        .join(&ws_id)
        .join(&v2_blob_id);
    let honest_v2_manifest = fs::read(&manifest_path).unwrap();

    // (a) Forged key_chain manifest -> Alice fails closed WKEK_COMMITMENT_INVALID even with --confirm-revoked-signer!
    let forged_v2 = h.forge_v2_manifest_key_chain(&alice, &ws_id).await;
    fs::write(&manifest_path, &forged_v2).unwrap();
    h.clear_recorded();
    h.advance_totp();
    let f_t = h.totp_code(&alice.totp_secret);
    let mut f_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &f_t]);
    let e_forged = h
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
            &mut f_in,
        )
        .await
        .unwrap_err();
    // (a) Uncommitted disk swap with forged key_chain manifest -> caught strictly BEFORE
    //     decryption with MANIFEST_ROLLBACK_DETECTED even with --confirm-revoked-signer!
    assert!(
        e_forged.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "expected pre-decryption MANIFEST_ROLLBACK_DETECTED on tampered manifest blob, got {e_forged:?}"
    );
    h.assert_zero_mutations_recorded();

    // (b) Restore honest manifest -> Alice reads v1 doc via Path B, hits confirmation gate without flag,
    //     then confirms with --confirm-revoked-signer (stderr names dev_dan_t402_2) and rotates to active v3!
    fs::write(&manifest_path, &honest_v2_manifest).unwrap();
    h.advance_totp();
    let o_t = h.totp_code(&alice.totp_secret);
    let mut o_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &o_t]);
    let opened = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &v1_res_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut o_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(
        opened["plaintext_bytes"],
        json!(b"v1 confidential memo".len())
    );

    h.advance_totp();
    let nc_t = h.totp_code(&alice.totp_secret);
    let mut nc_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &nc_t]);
    let e_nc = h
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
            &mut nc_in,
        )
        .await
        .unwrap_err();
    assert!(e_nc.has_error_code(ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED));

    h.advance_totp();
    let cf_t = h.totp_code(&alice.totp_secret);
    let mut cf_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &cf_t]);
    let rot_v3 = h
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
            &mut cf_in,
        )
        .await
        .unwrap();
    assert!(rot_v3.stderr.contains("dev_dan_t402_2"));
    assert_eq!(rot_v3.json()["new_wk_version"], json!(3));

    // Alice & Bob resume uploads cleanly at v3, while Carol & dev_dan_t402_2 stay excluded!
    let v3_doc = h
        .encrypt_doc(&bob, &ws_id, "v3_resumed.txt", b"epoch 3 resumed", &[])
        .await
        .unwrap()
        .json();
    assert_eq!(v3_doc["wk_version"], json!(3));

    // Carol cannot access workspace (removed)
    assert!(h.status_ws(&carol, &ws_id).await.is_err());

    // Stolen dev_dan_t402_2 is permanently rejected by DPoP
    h.advance_totp();
    let stolen_t = h.totp_code(&dan.totp_secret);
    let mut stolen_in = ScriptedSecretInput::from_stdin_lines([dan2_pass, &stolen_t]);
    let e_stolen = h
        .run_cli(
            &dan2_cfg,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_dan_t402_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut stolen_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(e_stolen.http_status(), Some(401 | 403)),
        "revoked device must be locked out with 401/403, got {e_stolen:?}"
    );
}

#[tokio::test]
async fn t4_05_cli_compromised_server_full_mitm_campaign_tofu_ambush_and_equivocation_zero_leak() {
    let h = GateHarness::start().await;
    let alice = h.create_actor("alice_t4_05", "dev_alice_t405").await;
    let bob = h.create_actor("bob_t4_05", "dev_bob_t405_1").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Full MITM Campaign", false)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // Capture Bob's seq=1 roster before Bob pairs a 2nd device (seq=2)
    let captured_bob_seq1: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap1 = Arc::clone(&captured_bob_seq1);
    let bob_uid_c = bob.user_id.clone();
    h.set_mutator(move |method, path, body| {
        if method == "GET" && path.contains(&format!("/v1/users/{bob_uid_c}/devices/public-keys")) {
            *cap1.lock().unwrap() = Some(body.clone());
        }
        body
    });
    let _ = h.status_ws(&alice, &ws_id).await.unwrap();
    // Trigger fetching Bob's public keys cleanly via add-device on Alice? Use restricted encrypt with --share-with or rotate-wkek
    h.advance_totp();
    let t_seed = h.totp_code(&alice.totp_secret);
    let mut seed_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_seed]);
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
            &mut seed_in,
        )
        .await
        .unwrap();
    h.clear_mutator();
    let bob_seq1_resp = captured_bob_seq1.lock().unwrap().clone().unwrap();

    // Bob pairs dev_bob_t405_2 (roster_seq=2), Alice pins Bob at seq=2 via add-device
    let _bob2_cfg = h
        .pair_and_approve_second_device(&bob, "dev_bob_t405_2", "DevPass-Bob2-405!")
        .await;
    let captured_bob_seq2: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap2 = Arc::clone(&captured_bob_seq2);
    let bob_uid_c2 = bob.user_id.clone();
    h.set_mutator(move |method, path, body| {
        if method == "GET" && path.contains(&format!("/v1/users/{bob_uid_c2}/devices/public-keys"))
        {
            *cap2.lock().unwrap() = Some(body.clone());
        }
        body
    });
    h.advance_totp();
    let t_pin2 = h.totp_code(&alice.totp_secret);
    let mut pin2_in = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t_pin2]);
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
                "dev_bob_t405_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut pin2_in,
        )
        .await
        .unwrap();
    h.clear_mutator();
    let bob_seq2_resp = captured_bob_seq2.lock().unwrap().clone().unwrap();

    // Snapshot Alice's local pins before campaign
    let alice_pins =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let alice_ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let bob_pin_before = alice_pins
        .get_pin(&h.proxy_url, &UserId::new(&bob.user_id).unwrap())
        .unwrap()
        .unwrap();
    let ws_pin_before = alice_ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .unwrap()
        .security_pin;
    let blobs_before = h.count_workspace_blobs(&ws_id);

    // Helper: Alice tries `workspace add-device --user-id <bob>` to exercise recipient roster checks
    let run_alice_add_bob_dev = || async {
        h.advance_totp();
        let t = h.totp_code(&alice.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([&alice.dev_passphrase, &t]);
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
                "dev_bob_t405_2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    };

    // === PROBE 1: X25519 / ML-KEM key substitution -> DEVICE_ROSTER_UNVERIFIED ===
    h.clear_recorded();
    let bob_u = bob.user_id.clone();
    let fake_x25519 = BASE64_STANDARD.encode([0x33u8; 32]);
    h.set_mutator(move |m, p, mut b| {
        if m == "GET"
            && p.contains(&format!("/v1/users/{bob_u}/devices/public-keys"))
            && let Some(devs) = b.get_mut("devices").and_then(Value::as_array_mut)
        {
            for d in devs {
                d["public_key_b64"] = Value::String(fake_x25519.clone());
            }
        }
        b
    });
    assert!(
        run_alice_add_bob_dev()
            .await
            .unwrap_err()
            .has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // === PROBE 2: Rogue device injection -> DEVICE_ROSTER_UNVERIFIED ===
    h.clear_recorded();
    let bob_u = bob.user_id.clone();
    h.set_mutator(move |m, p, mut b| {
        if m == "GET"
            && p.contains(&format!("/v1/users/{bob_u}/devices/public-keys"))
            && let Some(devs) = b.get_mut("devices").and_then(Value::as_array_mut)
            && let Some(first) = devs.first().cloned()
        {
            let mut rogue = first;
            rogue["device_id"] = json!("dev_rogue_spy_405");
            devs.push(rogue);
        }
        b
    });
    assert!(
        run_alice_add_bob_dev()
            .await
            .unwrap_err()
            .has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // === PROBE 3: Authority-over-TOFU ambush (T4-11) -> IDENTITY_KEY_MISMATCH ===
    h.clear_recorded();
    let bob_u = bob.user_id.clone();
    let evil_rpk = BASE64_STANDARD.encode([0x99u8; 32]);
    h.set_mutator(move |m, p, mut b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_u}/devices/public-keys")) {
            if let Some(ri) = b.get_mut("root_identity").and_then(Value::as_object_mut) {
                ri.insert(
                    "root_public_key_b64".to_owned(),
                    Value::String(evil_rpk.clone()),
                );
            }
            if let Some(rs) = b.get_mut("roster_statement").and_then(Value::as_object_mut) {
                rs.insert("root_pk_b64".to_owned(), Value::String(evil_rpk.clone()));
            }
        }
        b
    });
    assert!(
        run_alice_add_bob_dev()
            .await
            .unwrap_err()
            .has_error_code(ERR_IDENTITY_KEY_MISMATCH)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // === PROBE 4a: Roster rollback (replay seq=1 after pinning seq=2) -> DEVICE_ROSTER_ROLLBACK ===
    h.clear_recorded();
    let bob_u = bob.user_id.clone();
    let seq1_clone = bob_seq1_resp.clone();
    h.set_mutator(move |m, p, b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_u}/devices/public-keys")) {
            return seq1_clone.clone();
        }
        b
    });
    assert!(
        run_alice_add_bob_dev()
            .await
            .unwrap_err()
            .has_error_code(ERR_DEVICE_ROSTER_ROLLBACK)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // === PROBE 4b: Roster equivocation (different valid seq=2 statement) -> DEVICE_ROSTER_EQUIVOCATION ===
    let bob_store = SessionStore::new(bob.config_dir.clone());
    let bob_root_ks = EncryptedAccountRootKeystore::load(
        &bob_store.root_keystore_path(&UserId::new(&bob.user_id).unwrap()),
    )
    .unwrap();
    let seq1_dom: DeviceRosterStatementDto =
        serde_json::from_value(bob_seq1_resp["roster_statement"].clone()).unwrap();
    let seq2_dom: DeviceRosterStatementDto =
        serde_json::from_value(bob_seq2_resp["roster_statement"].clone()).unwrap();
    let seq1_h = hash_device_roster_statement(&seq1_dom.to_statement().unwrap()).unwrap();
    let seq2_st = seq2_dom.to_statement().unwrap();
    let reg = PurgeRegistry::new();
    let equiv = bob_root_ks
        .with_unlocked_signing_key(
            &SecretText::new(&bob.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |rsk| {
                Ok(sign_device_roster_statement(
                    UnsignedDeviceRosterStatement {
                        user_id: bob.user_id.clone(),
                        root_generation: seq2_st.root_generation,
                        roster_seq: 2,
                        prev_hash: seq1_h,
                        issued_at: seq2_st.issued_at + 15,
                        entries: seq2_st.entries.clone(),
                    },
                    rsk,
                )?)
            },
        )
        .unwrap();
    let equiv_hash_hex = hex::encode(hash_device_roster_statement(&equiv).unwrap());
    let equiv_in = DeviceRosterStatementInputDto::from_statement(&equiv);
    let mut equiv_json = bob_seq2_resp["roster_statement"].clone();
    equiv_json["issued_at"] = json!(equiv_in.issued_at);
    equiv_json["signature_b64"] = json!(equiv_in.signature_b64);
    equiv_json["statement_hash_hex"] = json!(equiv_hash_hex);

    h.clear_recorded();
    let bob_u = bob.user_id.clone();
    h.set_mutator(move |m, p, mut b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_u}/devices/public-keys")) {
            b["roster_statement"] = equiv_json.clone();
            b["roster_statements"] = json!([equiv_json.clone()]);
        }
        b
    });
    let e_equiv = run_alice_add_bob_dev().await.unwrap_err();
    assert!(
        e_equiv.has_error_code(ERR_DEVICE_ROSTER_EQUIVOCATION),
        "expected DEVICE_ROSTER_EQUIVOCATION, got {e_equiv:?}"
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // === PROBE 4c: Roster stripping -> IDENTITY_KEY_MISMATCH ===
    h.clear_recorded();
    let bob_u = bob.user_id.clone();
    h.set_mutator(move |m, p, mut b| {
        if m == "GET" && p.contains(&format!("/v1/users/{bob_u}/devices/public-keys")) {
            b["root_identity"] = Value::Null;
            b["roster_statement"] = Value::Null;
            b["roster_statements"] = json!([]);
        }
        b
    });
    assert!(
        run_alice_add_bob_dev()
            .await
            .unwrap_err()
            .has_error_code(ERR_IDENTITY_KEY_MISMATCH)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // === PROBE 4d: Authority rollback -> WORKSPACE_AUTHORITY_INVALID ===
    h.clear_recorded();
    h.set_mutator(|m, p, mut b| {
        if m == "GET" && p.ends_with("/authority") {
            b["latest_authority_seq"] = json!(0);
            b["statements"] = json!([]);
        }
        b
    });
    assert!(
        h.encrypt_doc(&alice, &ws_id, "auth_rb.txt", b"no", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WORKSPACE_AUTHORITY_INVALID)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // === PROBE 4e + 5: Commitment equivocation & forged WKEK -> WKEK_COMMITMENT_INVALID ===
    h.clear_recorded();
    h.set_mutator(|m, p, mut b| {
        if m == "POST"
            && p == "/v1/keys/envelopes/retrieve"
            && let Some(c) = b.get_mut("wkek_commitment").and_then(Value::as_object_mut)
        {
            c.insert(
                "commitment_hash_hex".to_owned(),
                Value::String("ee".repeat(32)),
            );
            c.insert(
                "wkek_key_commitment_hex".to_owned(),
                Value::String("dd".repeat(32)),
            );
        }
        b
    });
    assert!(
        h.encrypt_doc(&alice, &ws_id, "comm_eq.txt", b"no", &[])
            .await
            .unwrap_err()
            .has_error_code(ERR_WKEK_COMMITMENT_INVALID)
    );
    h.assert_zero_mutations_recorded();
    h.clear_mutator();

    // Verify 0 new blobs & uncorrupted local pins throughout the entire MITM campaign
    assert_eq!(h.count_workspace_blobs(&ws_id), blobs_before);
    let bob_pin_after = alice_pins
        .get_pin(&h.proxy_url, &UserId::new(&bob.user_id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        bob_pin_after.root_public_key_b64,
        bob_pin_before.root_public_key_b64
    );
    assert_eq!(
        bob_pin_after.last_verified_roster_seq,
        bob_pin_before.last_verified_roster_seq
    );
    let ws_pin_after = alice_ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .unwrap()
        .security_pin;
    assert_eq!(ws_pin_after, ws_pin_before);

    // Restore honest pass-through -> Alice encrypts and Bob opens cleanly!
    let honest_doc = h
        .encrypt_doc(&alice, &ws_id, "post_mitm.txt", b"clean recovery!", &[])
        .await
        .unwrap()
        .json();
    let honest_res = honest_doc["resource_id"].as_str().unwrap().to_owned();

    let bob_out = h.work_dir.path().join("bob_reads_post_mitm.txt");
    h.advance_totp();
    let bob_t = h.totp_code(&bob.totp_secret);
    let mut bob_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &bob_t]);
    let _ = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &honest_res,
                "--output",
                bob_out.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_in,
        )
        .await
        .unwrap();
    assert_eq!(fs::read(&bob_out).unwrap(), b"clean recovery!");
}
