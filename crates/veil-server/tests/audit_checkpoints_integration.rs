//! ADR-005 Story 4 (M3) External Audit-Log Checkpointing & `REPEATABLE READ`
//! Verification Integration + Live-PostgreSQL 16 Suite:
//! - Empty & idle audit log no-op + zero-checkpoint `GET /v1/admin/audit-log/checkpoint`
//! - Phase A triggers (`interval_events`, `interval_secs`, high-severity events) + sub-microsecond truncation
//! - Deterministic `Notify`-gated zero-external-I/O-inside-lock proof (`HoldUntilReleased`)
//! - S3 Object Lock WORM `SigV4` mock server (`If-None-Match: *`, Object Lock headers, `412` matching-hash
//!   idempotent recovery vs `412` tampered-hash/signature `AUDIT_ANCHOR_CONFLICT`)
//! - Transparency witness webhook sink (Bearer auth, receipt persistence, `503` retry & recovery)
//! - Grace-window fail-closed gate (`503 AUDIT_ANCHORING_UNAVAILABLE`, read/audit endpoints stay open)
//! - `GET /v1/admin/audit-log/checkpoint` auth/RBAC/step-up/DPoP/query bounds & `OpenAPI` 51/51 parity
//! - Live Docker PostgreSQL 16 `REPEATABLE READ` concurrency + DB-writer truncation/rewrite/tamper attacks

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, StatusCode as AxumStatusCode};
use axum::response::IntoResponse;
use axum::routing::{post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone as _, Utc};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor as _, PgPool};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::JoinHandle;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_core::crypto::{
    Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, HybridClientKeyPair,
    MemoryLockPolicy, SignedAuditCheckpoint, SigningAlgorithm, sha256_digest,
    verify_audit_checkpoint,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768, build_device_self_pop_transcript,
    build_http_dpop_transcript, canonicalize_dpop_path_and_query,
};
use veil_core::{UserId, WorkspaceId};
use veil_server::{
    API_ROUTES, AUDIT_ANCHORING_UNAVAILABLE_CODE, AUDIT_ROLLBACK_DETECTED_CODE, AccountRole,
    AppState, Argon2Config, AuditChainViolation, AuditCheckpointCoordinator, AuditCheckpointSigner,
    AuditCheckpointSnapshotResponse, AuditLogEntry, AuditStore as _, BOOTSTRAP_TOKEN_HEADER, Clock,
    DEVICE_ID_HEADER, DPOP_HEADER, ExchangeSessionManager, GENESIS_AUDIT_HASH, InMemoryAuditStore,
    InMemoryDpopNonceStore, InMemoryIdentityStore, NewAuditEvent, PostgresIdentityStore,
    STEP_UP_HEADER, SecretString, ServerConfig, ServerError, build_router,
    spawn_audit_checkpoint_worker, truncate_to_micros, verify_audit_chain_segment,
    verify_audit_checkpoint_snapshot_against_anchor,
};

const OPENAPI_SPEC_STR: &str = include_str!("../../../docs/openapi/veil-server-v1.json");
const BOOTSTRAP_SECRET: &str = "m3_audit_checkpoint_bootstrap_secret_012345";

// ---------------------------------------------------------------------------
// Deterministic Sub-Microsecond Clock
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct SubSecClock {
    secs: AtomicI64,
    nanos: AtomicU32,
}

impl SubSecClock {
    fn new(secs: i64, nanos: u32) -> Self {
        Self {
            secs: AtomicI64::new(secs),
            nanos: AtomicU32::new(nanos),
        }
    }

    fn advance_secs(&self, delta: i64) {
        self.secs.fetch_add(delta, Ordering::SeqCst);
    }

    fn set_nanos(&self, nanos: u32) {
        self.nanos.store(nanos, Ordering::SeqCst);
    }
}

impl Clock for SubSecClock {
    fn now(&self) -> DateTime<Utc> {
        let secs = self.secs.load(Ordering::SeqCst);
        let nanos = self.nanos.load(Ordering::SeqCst);
        Utc.timestamp_opt(secs, nanos)
            .single()
            .expect("valid test timestamp")
    }
}

// ---------------------------------------------------------------------------
// In-Process Axum Mock S3 Object Lock WORM Server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CapturedS3Put {
    key: String,
    authorization: Option<String>,
    if_none_match: Option<String>,
    object_lock_mode: Option<String>,
    retain_until: Option<String>,
    content_sha256: Option<String>,
    checksum_sha256: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
enum MockS3Mode {
    Normal,
    CrashAfterStoreOnce {
        crashed: bool,
    },
    TamperedPreexisting412 {
        forged_body: Vec<u8>,
    },
    Preexisting412WithGetStatus {
        status: AxumStatusCode,
        body: Vec<u8>,
    },
    Preexisting412WithTransientGet503Once {
        failed_get_once: bool,
    },
    HoldUntilReleased {
        put_started: Arc<Notify>,
        release_put: Arc<Notify>,
    },
    Unavailable503,
}

struct MockS3State {
    mode: MockS3Mode,
    objects: HashMap<String, Vec<u8>>,
    puts: Vec<CapturedS3Put>,
    get_count: usize,
}

struct MockWormS3Server {
    endpoint: String,
    bucket: String,
    state: Arc<Mutex<MockS3State>>,
    handle: JoinHandle<()>,
}

impl Drop for MockWormS3Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockWormS3Server {
    async fn start(bucket: &str) -> Self {
        let state = Arc::new(Mutex::new(MockS3State {
            mode: MockS3Mode::Normal,
            objects: HashMap::new(),
            puts: Vec::new(),
            get_count: 0,
        }));
        let router = Router::new()
            .route("/{*key}", put(mock_s3_put).get(mock_s3_get))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            endpoint: format!("http://{addr}"),
            bucket: bucket.to_owned(),
            state,
            handle,
        }
    }

    async fn set_mode(&self, mode: MockS3Mode) {
        self.state.lock().await.mode = mode;
    }

    async fn puts(&self) -> Vec<CapturedS3Put> {
        self.state.lock().await.puts.clone()
    }

    async fn get_count(&self) -> usize {
        self.state.lock().await.get_count
    }

    async fn get_stored_checkpoint(&self, checkpoint_id: u64) -> Option<SignedAuditCheckpoint> {
        let key = format!(
            "{}/audit-checkpoints/ckpt_{checkpoint_id:020}.json",
            self.bucket
        );
        let bytes = self.state.lock().await.objects.get(&key).cloned()?;
        Some(serde_json::from_slice(&bytes).unwrap())
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

async fn mock_s3_put(
    AxumState(state): AxumState<Arc<Mutex<MockS3State>>>,
    AxumPath(key): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let captured = CapturedS3Put {
        key: key.clone(),
        authorization: header_str(&headers, "authorization"),
        if_none_match: header_str(&headers, "if-none-match"),
        object_lock_mode: header_str(&headers, "x-amz-object-lock-mode"),
        retain_until: header_str(&headers, "x-amz-object-lock-retain-until-date"),
        content_sha256: header_str(&headers, "x-amz-content-sha256"),
        checksum_sha256: header_str(&headers, "x-amz-checksum-sha256"),
        content_type: header_str(&headers, "content-type"),
        body: body.to_vec(),
    };

    let hold_handles = {
        let mut guard = state.lock().await;
        guard.puts.push(captured);
        match &guard.mode {
            MockS3Mode::HoldUntilReleased {
                put_started,
                release_put,
            } => Some((Arc::clone(put_started), Arc::clone(release_put))),
            _ => None,
        }
    };

    if let Some((put_started, release_put)) = hold_handles {
        put_started.notify_one();
        release_put.notified().await;
        let mut guard = state.lock().await;
        guard.objects.insert(key, body.to_vec());
        return (
            AxumStatusCode::OK,
            [("etag", "\"held-etag-001\"")],
            String::new(),
        );
    }

    let mut guard = state.lock().await;
    match &mut guard.mode {
        MockS3Mode::Unavailable503 => (
            AxumStatusCode::SERVICE_UNAVAILABLE,
            [("etag", "")],
            "s3 unavailable".to_owned(),
        ),
        MockS3Mode::TamperedPreexisting412 { .. }
        | MockS3Mode::Preexisting412WithGetStatus { .. } => (
            AxumStatusCode::PRECONDITION_FAILED,
            [("etag", "\"tampered-etag\"")],
            "precondition failed".to_owned(),
        ),
        MockS3Mode::Preexisting412WithTransientGet503Once { .. } => {
            guard.objects.entry(key).or_insert_with(|| body.to_vec());
            (
                AxumStatusCode::PRECONDITION_FAILED,
                [("etag", "\"preexisting-transient-etag\"")],
                "already exists".to_owned(),
            )
        }
        MockS3Mode::CrashAfterStoreOnce { crashed } => {
            if !*crashed {
                *crashed = true;
                guard.objects.insert(key, body.to_vec());
                (
                    AxumStatusCode::INTERNAL_SERVER_ERROR,
                    [("etag", "")],
                    "simulated crash after S3 store".to_owned(),
                )
            } else if guard.objects.contains_key(&key)
                && header_str(&headers, "if-none-match").as_deref() == Some("*")
            {
                (
                    AxumStatusCode::PRECONDITION_FAILED,
                    [("etag", "\"recovered-etag\"")],
                    "already exists".to_owned(),
                )
            } else {
                guard.objects.insert(key, body.to_vec());
                (AxumStatusCode::OK, [("etag", "\"ok-etag\"")], String::new())
            }
        }
        MockS3Mode::Normal | MockS3Mode::HoldUntilReleased { .. } => {
            if guard.objects.contains_key(&key)
                && header_str(&headers, "if-none-match").as_deref() == Some("*")
            {
                (
                    AxumStatusCode::PRECONDITION_FAILED,
                    [("etag", "\"existing-etag\"")],
                    "already exists".to_owned(),
                )
            } else {
                guard.objects.insert(key, body.to_vec());
                (
                    AxumStatusCode::OK,
                    [("etag", "\"worm-etag-ok\"")],
                    String::new(),
                )
            }
        }
    }
}

async fn mock_s3_get(
    AxumState(state): AxumState<Arc<Mutex<MockS3State>>>,
    AxumPath(key): AxumPath<String>,
) -> impl IntoResponse {
    let mut guard = state.lock().await;
    guard.get_count += 1;
    match &mut guard.mode {
        MockS3Mode::TamperedPreexisting412 { forged_body } => {
            return (
                AxumStatusCode::OK,
                [("etag", "\"tampered-etag\"")],
                forged_body.clone(),
            );
        }
        MockS3Mode::Preexisting412WithGetStatus { status, body } => {
            return (*status, [("etag", "")], body.clone());
        }
        MockS3Mode::Preexisting412WithTransientGet503Once { failed_get_once }
            if !*failed_get_once =>
        {
            *failed_get_once = true;
            return (
                AxumStatusCode::SERVICE_UNAVAILABLE,
                [("etag", "")],
                b"temporary s3 get outage".to_vec(),
            );
        }
        _ => {}
    }
    if let Some(bytes) = guard.objects.get(&key) {
        (
            AxumStatusCode::OK,
            [("etag", "\"worm-etag-ok\"")],
            bytes.clone(),
        )
    } else {
        (AxumStatusCode::NOT_FOUND, [("etag", "")], Vec::new())
    }
}

// ---------------------------------------------------------------------------
// In-Process Axum Mock Transparency Witness Webhook Server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CapturedWitnessPost {
    authorization: Option<String>,
    body: Vec<u8>,
}

struct MockWitnessState {
    unavailable: bool,
    posts: Vec<CapturedWitnessPost>,
}

struct MockWitnessServer {
    url: String,
    state: Arc<Mutex<MockWitnessState>>,
    handle: JoinHandle<()>,
}

impl Drop for MockWitnessServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockWitnessServer {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(MockWitnessState {
            unavailable: false,
            posts: Vec::new(),
        }));
        let router = Router::new()
            .route("/v1/witness/checkpoints", post(mock_witness_post))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            url: format!("http://{addr}/v1/witness/checkpoints"),
            state,
            handle,
        }
    }

    async fn set_unavailable(&self, unavailable: bool) {
        self.state.lock().await.unavailable = unavailable;
    }

    async fn posts(&self) -> Vec<CapturedWitnessPost> {
        self.state.lock().await.posts.clone()
    }
}

async fn mock_witness_post(
    AxumState(state): AxumState<Arc<Mutex<MockWitnessState>>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let mut guard = state.lock().await;
    guard.posts.push(CapturedWitnessPost {
        authorization: header_str(&headers, "authorization"),
        body: body.to_vec(),
    });
    if guard.unavailable {
        return (
            AxumStatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "witness unavailable" })),
        );
    }
    let idx = guard.posts.len();
    (
        AxumStatusCode::OK,
        Json(json!({ "witness_receipt_id": format!("wit-{idx:06}"), "status": "anchored" })),
    )
}

// ---------------------------------------------------------------------------
// Server & Auth Helpers
// ---------------------------------------------------------------------------

struct ServerFixture {
    base_url: String,
    client: Client,
    clock: Arc<SubSecClock>,
    state: AppState,
    audit: Arc<InMemoryAuditStore>,
    handle: JoinHandle<()>,
}

impl Drop for ServerFixture {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn make_config(extra: HashMap<String, String>) -> ServerConfig {
    let mut env: HashMap<String, String> = HashMap::from([
        ("VEIL_TOTP_ENCRYPTION_KEY".to_owned(), "5a".repeat(32)),
        ("VEIL_CAPABILITY_SIGNING_KEY".to_owned(), "6b".repeat(32)),
        (
            "VEIL_AUDIT_CHECKPOINT_SIGNING_KEY".to_owned(),
            "7c".repeat(32),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_KEY_ID".to_owned(),
            "test-audit-ckpt-v1".to_owned(),
        ),
        (
            "VEIL_ADMIN_BOOTSTRAP_TOKEN".to_owned(),
            BOOTSTRAP_SECRET.to_owned(),
        ),
        ("VEIL_REQUIRE_DEVICE_POP".to_owned(), "true".to_owned()),
    ]);
    env.extend(extra);
    let mut cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
    cfg.argon2 = Argon2Config::fast_for_tests();
    cfg.auth_rate_limit_max_requests = 10_000;
    cfg
}

impl ServerFixture {
    async fn spawn(extra_env: HashMap<String, String>, clock: Arc<SubSecClock>) -> Self {
        let cfg = Arc::new(make_config(extra_env));
        let (identity, policy, key_vault) = InMemoryIdentityStore::new_linked_triple(64);
        let identity = Arc::new(identity);
        let policy = Arc::new(policy);
        let key_vault = Arc::new(key_vault);
        let audit = Arc::new(InMemoryAuditStore::new());
        let exchange = Arc::new(ExchangeSessionManager::new());
        let dpop = Arc::new(InMemoryDpopNonceStore::new());
        let clock_dyn: Arc<dyn Clock> = clock.clone();

        let state = AppState::with_all_stores_and_dpop(
            cfg,
            identity.clone(),
            policy,
            key_vault,
            audit.clone(),
            exchange,
            dpop,
            clock_dyn,
        )
        .unwrap();
        let app = build_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        Self {
            base_url: format!("http://{addr}"),
            client: Client::new(),
            clock,
            state,
            audit,
            handle,
        }
    }
}

struct Actor {
    user_id: String,
    access_token: String,
    step_up_token: String,
}

struct DeviceBundle {
    device_id: String,
    dsk: Ed25519SigningKey,
}

fn totp_code_at(secret_b32: &str, unix_secs: u64) -> String {
    let raw = Secret::Encoded(secret_b32.to_owned()).to_bytes().unwrap();
    let totp = TOTP::new_unchecked(Algorithm::SHA1, 6, 1, 30, raw, None, String::new());
    totp.generate(unix_secs)
}

#[allow(clippy::too_many_arguments)]
async fn send_req(
    client: &Client,
    base_url: &str,
    clock: &dyn Clock,
    method: Method,
    path_and_query: &str,
    actor: Option<&Actor>,
    include_step_up: bool,
    device: Option<&DeviceBundle>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(&v).unwrap(),
        None => Vec::new(),
    };
    let mut req = client.request(method.clone(), format!("{base_url}{path_and_query}"));
    if !body_bytes.is_empty() {
        req = req
            .header("content-type", "application/json")
            .body(body_bytes.clone());
    }
    if let Some(a) = actor {
        req = req.header("authorization", format!("Bearer {}", a.access_token));
        if include_step_up {
            req = req.header(STEP_UP_HEADER, a.step_up_token.as_str());
        }
    }
    if let Some(dev) = device {
        let ts_ascii = clock.now().timestamp().to_string();
        let nonce_b64url = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes());
        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let canon_target = canonicalize_dpop_path_and_query(path, query).unwrap();
        let access_bytes = actor.map_or(&[][..], |a| a.access_token.as_bytes());
        let step_bytes = if include_step_up {
            actor.map_or(&[][..], |a| a.step_up_token.as_bytes())
        } else {
            &[]
        };
        let transcript = build_http_dpop_transcript(
            method.as_str(),
            &canon_target,
            &dev.device_id,
            &ts_ascii,
            &nonce_b64url,
            access_bytes,
            step_bytes,
            &body_bytes,
        );
        let sig = dev.dsk.sign(&transcript).unwrap();
        let proof = format!(
            "v1.{ts_ascii}.{nonce_b64url}.{}",
            URL_SAFE_NO_PAD.encode(sig.as_bytes())
        );
        req = req
            .header(DEVICE_ID_HEADER, dev.device_id.as_str())
            .header(DPOP_HEADER, proof);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    let val: Value = resp.json().await.unwrap_or(Value::Null);
    (status, val)
}

async fn login_and_step_up(
    client: &Client,
    base_url: &str,
    clock: &dyn Clock,
    username: &str,
    password: &str,
    user_id: String,
) -> Actor {
    let (st, login) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        "/v1/auth/login",
        None,
        false,
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login failed: {login}");
    let access_token = login["access_token"].as_str().unwrap().to_owned();

    let temp_actor = Actor {
        user_id: user_id.clone(),
        access_token: access_token.clone(),
        step_up_token: String::new(),
    };
    let (est, enroll) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        "/v1/auth/totp/enroll",
        Some(&temp_actor),
        false,
        None,
        Some(json!({ "current_password": password })),
    )
    .await;
    assert_eq!(est, StatusCode::OK, "totp enroll failed: {enroll}");
    let secret = enroll["secret_base32"].as_str().unwrap().to_owned();
    let now_secs = u64::try_from(clock.now().timestamp()).unwrap();
    let code = totp_code_at(&secret, now_secs);

    let (cst, confirm) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        "/v1/auth/totp/confirm",
        Some(&temp_actor),
        false,
        None,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "totp confirm failed: {confirm}");
    let step_up_token = confirm["step_up_token"].as_str().unwrap().to_owned();

    Actor {
        user_id,
        access_token,
        step_up_token,
    }
}

async fn provision_admin_via_bootstrap(
    client: &Client,
    base_url: &str,
    clock: &dyn Clock,
    username: &str,
    password: &str,
) -> Actor {
    let resp = client
        .post(format!("{base_url}/v1/admin/bootstrap"))
        .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.unwrap();
    let user_id = body["user_id"].as_str().unwrap().to_owned();
    login_and_step_up(client, base_url, clock, username, password, user_id).await
}

async fn provision_direct_account(
    state: &AppState,
    client: &Client,
    base_url: &str,
    clock: &dyn Clock,
    username: &str,
    password: &str,
    role: AccountRole,
) -> Actor {
    let pw = SecretString::new(password.to_owned());
    let summary = state.auth.register(username, &pw, role).await.unwrap();
    login_and_step_up(client, base_url, clock, username, password, summary.user_id).await
}

async fn enroll_device(
    client: &Client,
    base_url: &str,
    clock: &dyn Clock,
    actor: &Actor,
    device_id: &str,
) -> DeviceBundle {
    let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let dpk_bytes = *dsk.verifying_key().unwrap().as_bytes();
    let x25519_bytes = *kem.public_key().x25519.as_bytes();
    let mlkem_bytes = kem.public_key().ml_kem_768.as_bytes();
    let now_ts = clock.now().timestamp();
    let nonce: [u8; 16] = *Uuid::new_v4().as_bytes();
    let access_hash = sha256_digest(actor.access_token.as_bytes());
    let step_up_hash = sha256_digest(actor.step_up_token.as_bytes());
    let transcript = build_device_self_pop_transcript(
        &actor.user_id,
        device_id,
        DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
        &x25519_bytes,
        mlkem_bytes,
        &dpk_bytes,
        &access_hash,
        &step_up_hash,
        now_ts,
        &nonce,
    );
    let self_pop_sig = dsk.sign(&transcript).unwrap();

    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        "/v1/devices/enroll",
        Some(actor),
        true,
        None,
        Some(json!({
            "device_id": device_id,
            "label": "M3 Test Workstation",
            "algorithm": "x25519-mlkem768",
            "public_key_b64": BASE64_STANDARD.encode(x25519_bytes),
            "public_key_mlkem768_b64": BASE64_STANDARD.encode(mlkem_bytes),
            "public_key_ed25519_b64": BASE64_STANDARD.encode(dpk_bytes),
            "device_self_pop_ts_unix_secs": now_ts,
            "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
            "device_self_pop_sig_b64": BASE64_STANDARD.encode(self_pop_sig.as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "enroll_device failed: {body}");
    DeviceBundle {
        device_id: device_id.to_owned(),
        dsk,
    }
}

fn s3_env(mock: &MockWormS3Server) -> HashMap<String, String> {
    HashMap::from([
        (
            "VEIL_AUDIT_CHECKPOINT_S3_ENDPOINT".to_owned(),
            mock.endpoint.clone(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_BUCKET".to_owned(),
            mock.bucket.clone(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_REGION".to_owned(),
            "us-east-1".to_owned(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_ACCESS_KEY_ID".to_owned(),
            "AKIA_M3_TEST_ACCESS".to_owned(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_SECRET_ACCESS_KEY".to_owned(),
            "m3_test_secret_access_key_value".to_owned(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_OBJECT_LOCK_MODE".to_owned(),
            "COMPLIANCE".to_owned(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_RETENTION_DAYS".to_owned(),
            "365".to_owned(),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Test 1: Empty & Idle Audit Log No-Op + Zero-Checkpoint Snapshot Response
// ---------------------------------------------------------------------------

#[tokio::test]
async fn empty_and_idle_audit_log_noop_and_zero_checkpoint_endpoint() {
    let clock = Arc::new(SubSecClock::new(1_770_000_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;

    // Empty audit_log -> Phase A cleanly returns Ok(None).
    assert_eq!(
        srv.state
            .audit_checkpoints
            .capture_checkpoint_if_needed(true)
            .await
            .unwrap(),
        None
    );

    // Direct admin provisioning (not /admin/bootstrap) keeps checkpoints empty before interval.
    let admin = provision_direct_account(
        &srv.state,
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "direct_admin",
        "StrongAdminPass!123",
        AccountRole::Admin,
    )
    .await;
    let admin_dev = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &admin,
        "dev_direct_admin_01",
    )
    .await;

    // 1 low-severity event (device_enroll) with interval_events=100 -> still 0 checkpoints!
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "unexpected error: {body}");
    let snapshot: AuditCheckpointSnapshotResponse = serde_json::from_value(body).unwrap();
    assert_eq!(snapshot.head_seq, 1);
    assert!(snapshot.latest_checkpoint.is_none());
    assert_eq!(snapshot.checkpoints.len(), 0);
    assert_eq!(snapshot.chain_entries_segment.len(), 1);
    verify_audit_checkpoint_snapshot_against_anchor(
        &snapshot,
        srv.state.audit_checkpoints.signer().verifying_key(),
        None,
    )
    .unwrap();

    // Force-capture checkpoint 1, then immediately re-trigger on idle log -> Ok(None).
    let cp1 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .expect("checkpoint 1 created");
    assert_eq!(cp1.checkpoint_id, 1);
    assert_eq!(cp1.head_seq, 1);
    assert_eq!(cp1.prev_checkpoint_hash, [0u8; 32]);

    assert_eq!(
        srv.state
            .audit_checkpoints
            .capture_checkpoint_if_needed(true)
            .await
            .unwrap(),
        None,
        "idle audit log must cleanly no-op without duplicate head_seq"
    );
}

// ---------------------------------------------------------------------------
// Test 2: Phase A Triggers (interval_events, interval_secs, high-severity) &
//         Sub-Microsecond Nanosecond Truncation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn phase_a_triggers_and_sub_microsecond_truncation() {
    // Sub-microsecond nanoseconds (.123456789) MUST be truncated BEFORE signing!
    let clock = Arc::new(SubSecClock::new(1_770_010_000, 123_456_789));
    let mut env = HashMap::new();
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
        "3".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_INTERVAL_SECS".to_owned(),
        "60".to_owned(),
    );
    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;
    let vk = *srv.state.audit_checkpoints.signer().verifying_key();

    // High-severity trigger 1: admin_bootstrap captures checkpoint 1 immediately.
    let admin = provision_admin_via_bootstrap(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "admin_triggers",
        "StrongAdminPass!123",
    )
    .await;
    let snap1 = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            None,
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    let cp1 = snap1
        .latest_checkpoint
        .as_ref()
        .expect("admin_bootstrap must trigger checkpoint 1");
    assert_eq!(cp1.checkpoint_id, 1);
    assert_eq!(cp1.captured_at, truncate_to_micros(clock.now()));
    assert_eq!(cp1.captured_at.timestamp_subsec_nanos() % 1000, 0);
    verify_audit_checkpoint(&cp1.to_signed_audit_checkpoint(), &vk).unwrap();

    // Enroll 3 low-severity devices across 3 separate sessions -> interval_events=3 triggers checkpoint 2!
    let admin_dev = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &admin,
        "dev_trig_1",
    )
    .await;
    let u2 = provision_direct_account(
        &srv.state,
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "trig_user_2",
        "StrongUserPass!123",
        AccountRole::User,
    )
    .await;
    let _d2 = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &u2,
        "dev_trig_2",
    )
    .await;
    let snap_mid = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            None,
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    assert_eq!(
        snap_mid.latest_checkpoint.as_ref().unwrap().checkpoint_id,
        1
    );

    clock.set_nanos(987_654_321);
    let u3 = provision_direct_account(
        &srv.state,
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "trig_user_3",
        "StrongUserPass!123",
        AccountRole::User,
    )
    .await;
    let dev3 = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &u3,
        "dev_trig_3",
    )
    .await;
    let snap2 = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            None,
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    let cp2 = snap2.latest_checkpoint.as_ref().unwrap();
    assert_eq!(cp2.checkpoint_id, 2);
    assert_eq!(cp2.prev_checkpoint_hash, cp1.checkpoint_hash);
    verify_audit_checkpoint(&cp2.to_signed_audit_checkpoint(), &vk).unwrap();

    // High-severity trigger 2: device_revoke triggers checkpoint 3 immediately.
    let (rev_st, rev_body) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        &format!("/v1/devices/{}/revoke", dev3.device_id),
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "reason": "test_revocation" })),
    )
    .await;
    assert_eq!(rev_st, StatusCode::OK, "device revoke failed: {rev_body}");
    let snap3 = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            None,
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    assert_eq!(snap3.latest_checkpoint.as_ref().unwrap().checkpoint_id, 3);

    // High-severity trigger 3: policy mutation triggers checkpoint 4 immediately.
    let (pol_st, pol_body) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_m3_trigger/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({
            "effect": "allow",
            "condition": { "type": "always" }
        })),
    )
    .await;
    assert_eq!(
        pol_st,
        StatusCode::CREATED,
        "policy create failed: {pol_body}"
    );
    let snap4 = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            None,
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    assert_eq!(snap4.latest_checkpoint.as_ref().unwrap().checkpoint_id, 4);

    // High-severity trigger 4: account_revoke triggers checkpoint 5 immediately.
    let target = provision_direct_account(
        &srv.state,
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "revoke_me",
        "StrongUserPass!123",
        AccountRole::User,
    )
    .await;
    let (acc_st, acc_body) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        &format!("/v1/admin/accounts/{}/revoke", target.user_id),
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(acc_st, StatusCode::OK, "account revoke failed: {acc_body}");
    let snap5 = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            None,
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    assert_eq!(snap5.latest_checkpoint.as_ref().unwrap().checkpoint_id, 5);

    // interval_secs trigger: append 1 low-severity event, advance clock >= 60s -> checkpoint 6!
    let u4 = provision_direct_account(
        &srv.state,
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "trig_user_4",
        "StrongUserPass!123",
        AccountRole::User,
    )
    .await;
    let _d4 = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &u4,
        "dev_trig_4",
    )
    .await;
    assert_eq!(
        srv.audit
            .read_audit_checkpoint_snapshot(
                None,
                None,
                None,
                veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
                veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
            )
            .await
            .unwrap()
            .latest_checkpoint
            .unwrap()
            .checkpoint_id,
        5
    );
    clock.advance_secs(60);
    let cp6 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(false)
        .await
        .unwrap()
        .expect("interval_secs=60 must trigger checkpoint 6");
    assert_eq!(cp6.checkpoint_id, 6);
    verify_audit_checkpoint(&cp6.to_signed_audit_checkpoint(), &vk).unwrap();
}

// ---------------------------------------------------------------------------
// Test 3: Deterministic Notify-Gated Zero-External-I/O-Inside-Lock Proof
// ---------------------------------------------------------------------------

#[tokio::test]
async fn zero_external_io_inside_audit_lock_under_blocked_s3_put() {
    let clock = Arc::new(SubSecClock::new(1_770_020_000, 0));
    let mock_s3 = MockWormS3Server::start("veil-audit-lock-proof").await;
    let srv = ServerFixture::spawn(s3_env(&mock_s3), Arc::clone(&clock)).await;

    // Bootstrap & enroll admin device while S3 is normal, and drain checkpoint 1.
    let admin = provision_admin_via_bootstrap(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "lock_proof_admin",
        "StrongAdminPass!123",
    )
    .await;
    let admin_dev = Arc::new(
        enroll_device(
            &srv.client,
            &srv.base_url,
            srv.clock.as_ref(),
            &admin,
            "dev_lock_admin",
        )
        .await,
    );
    assert_eq!(
        srv.state
            .audit_checkpoints
            .flush_unanchored_checkpoints_once()
            .await
            .unwrap()
            .anchored,
        1
    );

    // Block S3 PUT indefinitely via deterministic Notify gate and start worker.
    let put_started = Arc::new(Notify::new());
    let release_put = Arc::new(Notify::new());
    mock_s3
        .set_mode(MockS3Mode::HoldUntilReleased {
            put_started: Arc::clone(&put_started),
            release_put: Arc::clone(&release_put),
        })
        .await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker =
        spawn_audit_checkpoint_worker(Arc::clone(&srv.state.audit_checkpoints), shutdown_rx);

    // Trigger checkpoint 2 (high-severity policy rule) -> worker enters S3 PUT and blocks!
    let (st_seed, seed_body) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_lock_seed/rules",
        Some(&admin),
        true,
        Some(admin_dev.as_ref()),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_seed, StatusCode::CREATED, "seed failed: {seed_body}");

    tokio::time::timeout(Duration::from_secs(5), put_started.notified())
        .await
        .expect("Phase B S3 PUT must enter flight");

    // While S3 PUT is held indefinitely, fire 10 concurrent audit-emitting HTTP mutations!
    let mut handles = Vec::new();
    for i in 0..10 {
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let clock_c = Arc::clone(&srv.clock);
        let dev_c = Arc::clone(&admin_dev);
        let actor = Actor {
            user_id: admin.user_id.clone(),
            access_token: admin.access_token.clone(),
            step_up_token: admin.step_up_token.clone(),
        };
        handles.push(tokio::spawn(async move {
            let (st, body) = send_req(
                &client,
                &base_url,
                clock_c.as_ref(),
                Method::POST,
                &format!("/v1/policies/ws_lock_conc_{i:02}/rules"),
                Some(&actor),
                true,
                Some(dev_c.as_ref()),
                Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "conc mutation {i} failed: {body}");
        }));
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        for h in handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("all 10 concurrent audit-emitting mutations must complete while S3 PUT is blocked");

    // Switch back to Normal and release the held S3 PUT so all remaining checkpoints anchor!
    mock_s3.set_mode(MockS3Mode::Normal).await;
    release_put.notify_one();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let unanchored = srv.audit.list_unanchored_checkpoints(50).await.unwrap();
            if unanchored.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("checkpoints must finish anchoring after releasing S3 PUT");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), worker).await;
}

// ---------------------------------------------------------------------------
// Test 4: S3 Object Lock WORM Happy Path, 412 Matching Recovery & 412 Conflict
// ---------------------------------------------------------------------------

#[tokio::test]
async fn s3_object_lock_worm_happy_path_412_recovery_and_412_tamper_conflict() {
    let clock = Arc::new(SubSecClock::new(1_770_030_000, 0));
    let mock_s3 = MockWormS3Server::start("veil-worm-bucket").await;
    let srv = ServerFixture::spawn(s3_env(&mock_s3), Arc::clone(&clock)).await;

    // 1. Happy path: checkpoint 1 PUT verifies all SigV4 + Object Lock headers + JSON body.
    let admin = provision_admin_via_bootstrap(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "s3_admin",
        "StrongAdminPass!123",
    )
    .await;
    let admin_dev = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &admin,
        "dev_s3_01",
    )
    .await;

    let report1 = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(report1.anchored, 1);
    assert_eq!(report1.conflicts, 0);
    assert_eq!(report1.failures, 0);

    let puts = mock_s3.puts().await;
    assert_eq!(puts.len(), 1);
    let put1 = &puts[0];
    assert_eq!(
        put1.key,
        "veil-worm-bucket/audit-checkpoints/ckpt_00000000000000000001.json"
    );
    assert_eq!(put1.if_none_match.as_deref(), Some("*"));
    assert_eq!(put1.object_lock_mode.as_deref(), Some("COMPLIANCE"));
    assert!(
        put1.retain_until
            .as_deref()
            .is_some_and(|s| s.ends_with('Z'))
    );
    assert!(
        put1.content_sha256
            .as_deref()
            .is_some_and(|s| s.len() == 64)
    );
    assert!(put1.checksum_sha256.is_some());
    assert_eq!(put1.content_type.as_deref(), Some("application/json"));
    assert!(
        put1.authorization
            .as_deref()
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_M3_TEST_ACCESS/"))
    );
    let s3_cp1: SignedAuditCheckpoint = serde_json::from_slice(&put1.body).unwrap();
    assert_eq!(s3_cp1.checkpoint_id, 1);
    verify_audit_checkpoint(
        &s3_cp1,
        srv.state.audit_checkpoints.signer().verifying_key(),
    )
    .unwrap();

    // 2. 412 CrashAfterStoreOnce recovery: S3 stores object then returns 500 -> retry gets 412 ->
    //    GET matches hash & signature in constant time -> marks DB anchored idempotently!
    mock_s3
        .set_mode(MockS3Mode::CrashAfterStoreOnce { crashed: false })
        .await;
    let (pol_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_s3_412/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({
            "effect": "allow",
            "condition": { "type": "always" }
        })),
    )
    .await;
    assert_eq!(pol_st, StatusCode::CREATED);

    let fail_report = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(fail_report.anchored, 0);
    assert_eq!(fail_report.failures, 1);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    let recover_report = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(recover_report.anchored, 1);
    assert_eq!(recover_report.conflicts, 0);
    assert_eq!(mock_s3.get_count().await, 1);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        0
    );

    let snap_after_412 = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            Some(2),
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    let cp2 = snap_after_412.anchor_checkpoint.unwrap();
    assert_eq!(
        cp2.external_anchor_uri.as_deref(),
        Some("s3://veil-worm-bucket/audit-checkpoints/ckpt_00000000000000000002.json")
    );
    assert!(
        cp2.external_anchor_receipt
            .as_deref()
            .is_some_and(|r| r.contains("\"recovered_412\":true"))
    );

    // 3a. 412 Tampered checkpoint_hash -> AUDIT_ANCHOR_CONFLICT & refuses to mark DB anchored!
    let (pol_st2, _) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_s3_412_tamper/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({
            "effect": "allow",
            "condition": { "type": "always" }
        })),
    )
    .await;
    assert_eq!(pol_st2, StatusCode::CREATED);

    let unanchored = srv.audit.list_unanchored_checkpoints(10).await.unwrap();
    assert_eq!(unanchored.len(), 1);
    let mut forged_hash_cp = unanchored[0].to_signed_audit_checkpoint();
    forged_hash_cp.checkpoint_hash[0] ^= 0xFF;
    mock_s3
        .set_mode(MockS3Mode::TamperedPreexisting412 {
            forged_body: serde_json::to_vec(&forged_hash_cp).unwrap(),
        })
        .await;

    let conflict_hash = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(conflict_hash.anchored, 0);
    assert_eq!(conflict_hash.conflicts, 1);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    // 3b. 412 Tampered signature (same checkpoint_hash!) -> ALSO AUDIT_ANCHOR_CONFLICT!
    let mut forged_sig_cp = unanchored[0].to_signed_audit_checkpoint();
    let mut bad_sig_bytes = *forged_sig_cp.signature.as_bytes();
    bad_sig_bytes[0] ^= 0x80;
    forged_sig_cp.signature = Ed25519Signature::from_bytes(bad_sig_bytes);
    mock_s3
        .set_mode(MockS3Mode::TamperedPreexisting412 {
            forged_body: serde_json::to_vec(&forged_sig_cp).unwrap(),
        })
        .await;

    let conflict_sig = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(conflict_sig.anchored, 0);
    assert_eq!(conflict_sig.conflicts, 1);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    // 3c. 412 Tampered remaining fields (prev_checkpoint_hash, signer_key_id, format_version,
    //     signature_algorithm, pq_signature) while preserving checkpoint_hash & signature ->
    //     EACH MUST produce AUDIT_ANCHOR_CONFLICT and leave DB row unanchored!
    let base_cp3 = unanchored[0].to_signed_audit_checkpoint();
    let tampered_cases: [(&str, SignedAuditCheckpoint); 5] = [
        ("prev_checkpoint_hash", {
            let mut cp = base_cp3.clone();
            cp.prev_checkpoint_hash[0] ^= 0xFF;
            cp
        }),
        ("signer_key_id", {
            let mut cp = base_cp3.clone();
            cp.signer_key_id = "EVIL_TAMPERED_SIGNER_KEY_ID".to_owned();
            cp
        }),
        ("format_version", {
            let mut cp = base_cp3.clone();
            cp.format_version = 999;
            cp
        }),
        ("signature_algorithm", {
            let mut cp = base_cp3.clone();
            cp.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
            cp
        }),
        ("pq_signature", {
            let mut cp = base_cp3.clone();
            cp.pq_signature = Some(vec![0xAA, 0xBB, 0xCC]);
            cp
        }),
    ];
    for (label, tampered_cp) in tampered_cases {
        mock_s3
            .set_mode(MockS3Mode::TamperedPreexisting412 {
                forged_body: serde_json::to_vec(&tampered_cp).unwrap(),
            })
            .await;
        let rep = srv
            .state
            .audit_checkpoints
            .flush_unanchored_checkpoints_once()
            .await
            .unwrap();
        assert_eq!(
            rep.anchored, 0,
            "tampered {label} must NOT mark DB row anchored"
        );
        assert_eq!(
            rep.conflicts, 1,
            "tampered {label} MUST emit AUDIT_ANCHOR_CONFLICT"
        );
        assert_eq!(rep.failures, 0, "tampered {label} is conflict, not failure");
        assert_eq!(
            srv.audit
                .list_unanchored_checkpoints(10)
                .await
                .unwrap()
                .len(),
            1,
            "DB row must stay unanchored after tampered {label}"
        );
    }

    // 3d. 412 with definitive 404 GET, unparseable JSON, and oversized (> 1 MiB) body -> Conflict!
    for (label, mode) in [
        (
            "404_get",
            MockS3Mode::Preexisting412WithGetStatus {
                status: AxumStatusCode::NOT_FOUND,
                body: Vec::new(),
            },
        ),
        (
            "invalid_json",
            MockS3Mode::Preexisting412WithGetStatus {
                status: AxumStatusCode::OK,
                body: b"{not valid json".to_vec(),
            },
        ),
        (
            "oversized_body",
            MockS3Mode::Preexisting412WithGetStatus {
                status: AxumStatusCode::OK,
                body: vec![b' '; (1024 * 1024) + 64],
            },
        ),
    ] {
        mock_s3.set_mode(mode).await;
        let rep = srv
            .state
            .audit_checkpoints
            .flush_unanchored_checkpoints_once()
            .await
            .unwrap();
        assert_eq!(rep.anchored, 0, "{label} must not anchor");
        assert_eq!(rep.conflicts, 1, "{label} must raise conflict");
        assert_eq!(rep.failures, 0, "{label} must not be transient failure");
    }

    // 4. 412 followed by transient 503 on follow-up GET -> Unavailable (failures=1, conflicts=0),
    //    NOT a false-positive AUDIT_ANCHOR_CONFLICT, and recovers cleanly on next flush!
    mock_s3
        .set_mode(MockS3Mode::Preexisting412WithTransientGet503Once {
            failed_get_once: false,
        })
        .await;
    let transient_rep = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(transient_rep.anchored, 0);
    assert_eq!(
        transient_rep.conflicts, 0,
        "transient 503 on post-412 GET must NOT trigger AUDIT_ANCHOR_CONFLICT"
    );
    assert_eq!(transient_rep.failures, 1);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    let recovered_after_503 = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(recovered_after_503.anchored, 1);
    assert_eq!(recovered_after_503.conflicts, 0);
    assert_eq!(recovered_after_503.failures, 0);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        0
    );
}

// ---------------------------------------------------------------------------
// Test 5: Transparency Witness Webhook Sink (Happy Path + 503 Retry/Recovery)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn witness_webhook_sink_happy_path_and_503_recovery() {
    let clock = Arc::new(SubSecClock::new(1_770_040_000, 0));
    let witness = MockWitnessServer::start().await;
    let env = HashMap::from([
        (
            "VEIL_AUDIT_CHECKPOINT_WITNESS_URL".to_owned(),
            witness.url.clone(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_WITNESS_BEARER_TOKEN".to_owned(),
            "wit_secret_token_999".to_owned(),
        ),
    ]);
    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;

    witness.set_unavailable(true).await;
    let _admin = provision_admin_via_bootstrap(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "witness_admin",
        "StrongAdminPass!123",
    )
    .await;

    // Witness 503 -> unanchored remains pending.
    let fail_rep = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(fail_rep.failures, 1);
    assert_eq!(fail_rep.anchored, 0);

    // Witness recovers -> anchors cleanly with Bearer auth & receipt persisted.
    witness.set_unavailable(false).await;
    let ok_rep = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(ok_rep.anchored, 1);
    assert_eq!(ok_rep.failures, 0);

    let posts = witness.posts().await;
    assert_eq!(posts.len(), 2);
    assert_eq!(
        posts[1].authorization.as_deref(),
        Some("Bearer wit_secret_token_999")
    );
    let sent_cp: SignedAuditCheckpoint = serde_json::from_slice(&posts[1].body).unwrap();
    assert_eq!(sent_cp.checkpoint_id, 1);

    let snap = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            Some(1),
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    let cp1 = snap.anchor_checkpoint.unwrap();
    assert_eq!(
        cp1.external_anchor_uri.as_deref(),
        Some(witness.url.as_str())
    );
    assert!(
        cp1.external_anchor_receipt
            .as_deref()
            .is_some_and(|r| r.contains("wit-000002"))
    );
}

// ---------------------------------------------------------------------------
// Test 6: Grace-Window Fail-Closed Gate (503 AUDIT_ANCHORING_UNAVAILABLE)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn grace_window_fail_closed_pauses_mutations_keeps_reads_open_and_recovers() {
    let clock = Arc::new(SubSecClock::new(1_770_050_000, 0));
    let mock_s3 = MockWormS3Server::start("veil-grace-worm").await;
    let mut env = s3_env(&mock_s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED".to_owned(),
        "true".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_GRACE_SECS".to_owned(),
        "60".to_owned(),
    );

    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;

    // Start with S3 healthy -> bootstrap & anchor checkpoint 1.
    let admin = provision_admin_via_bootstrap(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "grace_admin",
        "StrongAdminPass!123",
    )
    .await;
    let admin_dev = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &admin,
        "dev_grace_01",
    )
    .await;
    assert_eq!(
        srv.state
            .audit_checkpoints
            .flush_unanchored_checkpoints_once()
            .await
            .unwrap()
            .anchored,
        1
    );

    // Take S3 offline and trigger checkpoint 2 (unanchored at t = 0).
    mock_s3.set_mode(MockS3Mode::Unavailable503).await;
    let (st_ok0, _) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_grace/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_ok0, StatusCode::CREATED);

    // At 59s and 60s (<= grace_secs), mutations MUST still succeed.
    clock.advance_secs(59);
    let (st_59, _) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_grace/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_59, StatusCode::CREATED);

    clock.advance_secs(1); // total elapsed = 60s == grace_secs
    let (st_60, _) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_grace/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_60, StatusCode::CREATED);

    // At 61s (> grace_secs), audit-protected write mutations MUST fail closed with 503!
    clock.advance_secs(1);
    let (st_61, body_61) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_grace/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_61, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_61["error"]["code"], AUDIT_ANCHORING_UNAVAILABLE_CODE);

    // Reads & GET /v1/admin/audit-log/checkpoint MUST stay open during outage!
    let (get_cp_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(get_cp_st, StatusCode::OK);

    let (get_log_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::GET,
        "/v1/admin/audit-log",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(get_log_st, StatusCode::OK);

    // S3 recovers & outbox flushes -> mutations immediately resume!
    mock_s3.set_mode(MockS3Mode::Normal).await;
    let flush_rep = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert!(flush_rep.anchored >= 1);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        0
    );

    let (st_recovered, _) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_grace/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_recovered, StatusCode::CREATED);
}

// ---------------------------------------------------------------------------
// Test 7: GET /v1/admin/audit-log/checkpoint Auth/Query Boundaries, Verifier &
//         OpenAPI 3.1.0 51/51 Parity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn checkpoint_endpoint_auth_query_verifier_and_openapi_51_parity() {
    let clock = Arc::new(SubSecClock::new(1_770_060_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;

    let admin = provision_admin_via_bootstrap(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "ep_admin",
        "StrongAdminPass!123",
    )
    .await;
    let admin_dev = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &admin,
        "dev_ep_admin",
    )
    .await;

    let user = provision_direct_account(
        &srv.state,
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "ep_regular_user",
        "StrongUserPass!123",
        AccountRole::User,
    )
    .await;
    let user_dev = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &user,
        "dev_ep_user",
    )
    .await;

    // Non-admin -> 403 ADMIN_REQUIRED
    let (st_non_admin, b_non_admin) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&user),
        true,
        Some(&user_dev),
        None,
    )
    .await;
    assert_eq!(st_non_admin, StatusCode::FORBIDDEN);
    assert_eq!(b_non_admin["error"]["code"], "ADMIN_REQUIRED");

    // Missing TOTP step-up -> 403 TOTP_STEP_UP_REQUIRED
    let (st_no_step, b_no_step) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        false,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st_no_step, StatusCode::FORBIDDEN);
    assert_eq!(b_no_step["error"]["code"], "TOTP_STEP_UP_REQUIRED");

    // Missing DPoP -> 401 DPOP_PROOF_MISSING
    let (st_no_dpop, b_no_dpop) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        true,
        None,
        None,
    )
    .await;
    assert_eq!(st_no_dpop, StatusCode::UNAUTHORIZED);
    assert_eq!(b_no_dpop["error"]["code"], "DPOP_PROOF_MISSING");

    // Invalid query parameters -> 400 INVALID_QUERY_PARAM
    for bad_q in [
        "/v1/admin/audit-log/checkpoint?since_seq=-1",
        "/v1/admin/audit-log/checkpoint?anchor_checkpoint_id=0",
        "/v1/admin/audit-log/checkpoint?since_checkpoint_id=0",
    ] {
        let (st_bad, body_bad) = send_req(
            &srv.client,
            &srv.base_url,
            srv.clock.as_ref(),
            Method::GET,
            bad_q,
            Some(&admin),
            true,
            Some(&admin_dev),
            None,
        )
        .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST, "{bad_q} -> {body_bad}");
        assert_eq!(body_bad["error"]["code"], "INVALID_QUERY_PARAM");
    }

    // Create checkpoint 2 & checkpoint 3 via policy rules, then query anchored snapshot.
    for ws in ["ws_q1", "ws_q2"] {
        let (st, _) = send_req(
            &srv.client,
            &srv.base_url,
            srv.clock.as_ref(),
            Method::POST,
            &format!("/v1/policies/{ws}/rules"),
            Some(&admin),
            true,
            Some(&admin_dev),
            Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // Fetch checkpoint 1 as external anchor, then verify full snapshot from anchor 1 -> latest 3.
    let raw_cp1 = srv
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            Some(1),
            None,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap()
        .anchor_checkpoint
        .unwrap()
        .to_signed_audit_checkpoint();

    let query_url = format!(
        "/v1/admin/audit-log/checkpoint?since_seq={}&anchor_checkpoint_id=1&since_checkpoint_id=1",
        raw_cp1.head_seq
    );
    let (st_ok, snap_val) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::GET,
        &query_url,
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "snapshot failed: {snap_val}");
    let snapshot: AuditCheckpointSnapshotResponse = serde_json::from_value(snap_val).unwrap();
    assert_eq!(snapshot.checkpoints.len(), 3);
    assert_eq!(
        snapshot.latest_checkpoint.as_ref().unwrap().checkpoint_id,
        3
    );
    let vk = srv.state.audit_checkpoints.signer().verifying_key();
    verify_audit_checkpoint_snapshot_against_anchor(&snapshot, vk, Some(&raw_cp1)).unwrap();

    // Negative verifier checks:
    // (a) Rewound head_seq -> AuditRollbackDetected
    let mut rewound = snapshot.clone();
    rewound.head_seq = raw_cp1.head_seq - 1;
    let err_rewind =
        verify_audit_checkpoint_snapshot_against_anchor(&rewound, vk, Some(&raw_cp1)).unwrap_err();
    assert_eq!(err_rewind.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (b) Missing anchor_checkpoint -> AuditRollbackDetected
    let mut missing_anchor = snapshot.clone();
    missing_anchor.anchor_checkpoint = None;
    missing_anchor.checkpoints.remove(0);
    let err_missing =
        verify_audit_checkpoint_snapshot_against_anchor(&missing_anchor, vk, Some(&raw_cp1))
            .unwrap_err();
    assert_eq!(err_missing.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (c) Mutated chain segment entry -> AuditRollbackDetected
    let mut tampered_seg = snapshot.clone();
    tampered_seg.chain_entries_segment[0].reason_code = "FORGED".to_owned();
    let err_seg =
        verify_audit_checkpoint_snapshot_against_anchor(&tampered_seg, vk, Some(&raw_cp1))
            .unwrap_err();
    assert_eq!(err_seg.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (d) Wrong verifying key -> AuditRollbackDetected
    let other_vk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort)
        .unwrap()
        .verifying_key()
        .unwrap();
    assert_eq!(
        verify_audit_checkpoint_snapshot_against_anchor(&snapshot, &other_vk, Some(&raw_cp1))
            .unwrap_err()
            .code,
        AUDIT_ROLLBACK_DETECTED_CODE
    );

    // OpenAPI 3.1.0 55/55 parity & schema check.
    assert!(!OPENAPI_SPEC_STR.contains("DPOP_SIGNATURE_INVALID"));
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(API_ROUTES.len(), 55);
    let paths = spec["paths"].as_object().unwrap();
    let mut spec_routes = BTreeSet::new();
    for (p, item) in paths {
        for m in item.as_object().unwrap().keys() {
            spec_routes.insert((m.to_ascii_uppercase(), p.clone()));
        }
    }
    let code_routes: BTreeSet<(String, String)> = API_ROUTES
        .iter()
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
    assert_eq!(spec_routes, code_routes);
    assert!(spec["components"]["schemas"]["AuditLogEntry"].is_object());
    assert!(spec["components"]["schemas"]["AuditCheckpointDto"].is_object());
    assert!(spec["components"]["schemas"]["AuditCheckpointSnapshotResponse"].is_object());
}

// ---------------------------------------------------------------------------
// Test 8: Live Docker PostgreSQL 16 (REPEATABLE READ + Concurrency +
//         TIMESTAMPTZ Truncation + 3 DB-Writer Rollback/Tamper Attacks)
// ---------------------------------------------------------------------------

struct IsolatedPgSchema {
    base_pool: PgPool,
    pool: PgPool,
    schema_name: String,
}

impl IsolatedPgSchema {
    async fn create(max_connections: u32) -> Self {
        let db_url = std::env::var("VEIL_TEST_DATABASE_URL")
            .expect("VEIL_TEST_DATABASE_URL must be set for live PostgreSQL tests");
        let base_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&db_url)
            .await
            .expect("connect base pool to live PostgreSQL");

        let schema_name = format!("veil_m3_{}", Uuid::new_v4().simple());
        sqlx::query(&format!(r#"CREATE SCHEMA "{schema_name}""#))
            .execute(&base_pool)
            .await
            .expect("create isolated test schema");

        let set_path_sql = format!(r#"SET search_path TO "{schema_name}""#);
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .after_connect(move |conn, _meta| {
                let sql = set_path_sql.clone();
                Box::pin(async move {
                    conn.execute(sql.as_str()).await?;
                    Ok(())
                })
            })
            .connect(&db_url)
            .await
            .expect("connect isolated schema pool");

        let pg_identity = PostgresIdentityStore::new(pool.clone());
        pg_identity
            .migrate()
            .await
            .expect("apply embedded migrations 0001..=0013 in isolated schema");

        Self {
            base_pool,
            pool,
            schema_name,
        }
    }

    async fn cleanup(self) {
        self.pool.close().await;
        let _ = sqlx::query(&format!(
            r#"DROP SCHEMA IF EXISTS "{}" CASCADE"#,
            self.schema_name
        ))
        .execute(&self.base_pool)
        .await;
        self.base_pool.close().await;
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn live_pg16_audit_checkpoints_repeatable_read_concurrency_and_db_writer_attacks() {
    let isolated = IsolatedPgSchema::create(16).await;
    let mock_s3 = MockWormS3Server::start("veil-pg16-worm").await;
    let clock = Arc::new(SubSecClock::new(1_770_100_000, 456_789_123));

    let mut env = s3_env(&mock_s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
        "3".to_owned(),
    );
    let cfg = Arc::new(make_config(env));
    let pg_identity = Arc::new(PostgresIdentityStore::new(isolated.pool.clone()));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let state = AppState::with_postgres(cfg, pg_identity, clock_dyn).unwrap();
    let vk: Ed25519VerifyingKey = *state.audit_checkpoints.signer().verifying_key();

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let client = Client::new();

    // 1. Bootstrap admin (checkpoint 1) + enroll device + create policy rules (checkpoints 2 & 3).
    let admin = provision_admin_via_bootstrap(
        &client,
        &base_url,
        clock.as_ref(),
        "pg16_admin",
        "StrongPgAdminPass!123",
    )
    .await;
    let admin_dev = enroll_device(&client, &base_url, clock.as_ref(), &admin, "dev_pg16_01").await;

    // Dual-backend trait parity checks on live PostgreSQL 16 (matching InMemoryAuditStore):
    // While checkpoint 1 is unanchored, limit=0 MUST return 0 rows and limit=usize::MAX returns it.
    assert!(
        state
            .audit_store
            .list_unanchored_checkpoints(0)
            .await
            .unwrap()
            .is_empty(),
        "PostgresAuditStore::list_unanchored_checkpoints(0) must return 0 rows"
    );
    assert_eq!(
        state
            .audit_store
            .list_unanchored_checkpoints(usize::MAX)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        state
            .audit_store
            .mark_checkpoint_anchored(u64::MAX, "s3://bucket/key", "{}")
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
    assert!(matches!(
        state
            .audit_store
            .read_audit_checkpoint_snapshot(
                None,
                Some(u64::MAX),
                None,
                veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
                veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
            )
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
    assert!(matches!(
        state
            .audit_store
            .read_audit_checkpoint_snapshot(
                None,
                None,
                Some(u64::MAX),
                veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
                veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
            )
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
    assert_eq!(
        state
            .audit_store
            .persist_audit_checkpoint_if_needed(
                state.audit_checkpoints.signer(),
                clock.now(),
                100,
                u64::MAX,
                false,
            )
            .await
            .unwrap(),
        None,
        "u64::MAX interval_secs must not panic on PostgresAuditStore"
    );

    // Anchor checkpoint 1 via normal S3 PUT.
    assert_eq!(
        state
            .audit_checkpoints
            .flush_unanchored_checkpoints_once()
            .await
            .unwrap()
            .anchored,
        1
    );

    // Create checkpoint 2 and test 412 CrashAfterStoreOnce recovery against live PG!
    mock_s3
        .set_mode(MockS3Mode::CrashAfterStoreOnce { crashed: false })
        .await;
    let (p2_st, _) = send_req(
        &client,
        &base_url,
        clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_pg_1/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(p2_st, StatusCode::CREATED);
    assert_eq!(
        state
            .audit_checkpoints
            .flush_unanchored_checkpoints_once()
            .await
            .unwrap()
            .failures,
        1
    );
    assert_eq!(
        state
            .audit_checkpoints
            .flush_unanchored_checkpoints_once()
            .await
            .unwrap()
            .anchored,
        1
    );

    // Create checkpoint 3 with different sub-microsecond nanos, anchor normally.
    mock_s3.set_mode(MockS3Mode::Normal).await;
    clock.set_nanos(789_012_345);
    let (p3_st, _) = send_req(
        &client,
        &base_url,
        clock.as_ref(),
        Method::POST,
        "/v1/policies/ws_pg_2/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(p3_st, StatusCode::CREATED);
    assert_eq!(
        state
            .audit_checkpoints
            .flush_unanchored_checkpoints_once()
            .await
            .unwrap()
            .anchored,
        1
    );

    // Save external WORM copy of checkpoint 3 (independent of Postgres!).
    let ext_cp3 = mock_s3
        .get_stored_checkpoint(3)
        .await
        .expect("checkpoint 3 anchored in S3 WORM");
    verify_audit_checkpoint(&ext_cp3, &vk).unwrap();

    // 2. Verify live-PG TIMESTAMPTZ round-trip + REPEATABLE READ snapshot verifies cleanly.
    let (snap_st, snap_val) = send_req(
        &client,
        &base_url,
        clock.as_ref(),
        Method::GET,
        &format!(
            "/v1/admin/audit-log/checkpoint?since_seq={}&anchor_checkpoint_id=3&since_checkpoint_id=3",
            ext_cp3.head_seq
        ),
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(
        snap_st,
        StatusCode::OK,
        "live PG snapshot failed: {snap_val}"
    );
    let live_snap: AuditCheckpointSnapshotResponse = serde_json::from_value(snap_val).unwrap();
    verify_audit_checkpoint_snapshot_against_anchor(&live_snap, &vk, Some(&ext_cp3)).unwrap();

    // 3. Concurrent REPEATABLE READ readers racing live audit writers & checkpoint captures!
    let mut reader_handles = Vec::new();
    let mut writer_handles = Vec::new();
    for i in 0..8 {
        let state_w = state.clone();
        let clock_w = Arc::clone(&clock);
        let admin_uid = UserId::new(admin.user_id.clone()).unwrap();
        writer_handles.push(tokio::spawn(async move {
            for j in 0..3 {
                let ev = NewAuditEvent::new(
                    clock_w.now(),
                    admin_uid.clone(),
                    "device_enroll",
                    "allow",
                    "CONC_TEST",
                    json!({ "worker": i, "iter": j }),
                )
                .with_workspace(Some(WorkspaceId::new("ws_pg_conc").unwrap()));
                let entry = state_w.audit_store.append_audit_event(ev).await.unwrap();
                let _ = state_w
                    .audit_checkpoints
                    .on_audit_event_appended(entry.seq, false)
                    .await
                    .unwrap();
            }
        }));
    }
    for _ in 0..8 {
        let client_r = client.clone();
        let base_r = base_url.clone();
        let clock_r = Arc::clone(&clock);
        let actor_r = Actor {
            user_id: admin.user_id.clone(),
            access_token: admin.access_token.clone(),
            step_up_token: admin.step_up_token.clone(),
        };
        let dev_r_id = admin_dev.device_id.clone();
        let vk_r = vk;
        let ext_r = ext_cp3.clone();
        let state_r = state.clone();
        reader_handles.push(tokio::spawn(async move {
            for _ in 0..5 {
                let snap = state_r
                    .audit_store
                    .read_audit_checkpoint_snapshot(
                        Some(ext_r.head_seq),
                        Some(3),
                        Some(3),
                        veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
                        veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
                    )
                    .await
                    .unwrap();
                let resp = AuditCheckpointSnapshotResponse {
                    checkpoint_verifying_key_b64: state_r
                        .audit_checkpoints
                        .signer()
                        .verifying_key_b64(),
                    signer_key_id: state_r.audit_checkpoints.signer().key_id().to_owned(),
                    head_seq: snap.head_seq,
                    latest_checkpoint: snap
                        .latest_checkpoint
                        .as_ref()
                        .map(veil_server::AuditCheckpointRecord::to_dto),
                    anchor_checkpoint: snap
                        .anchor_checkpoint
                        .as_ref()
                        .map(veil_server::AuditCheckpointRecord::to_dto),
                    anchor_head_entry_hash_hex: snap.anchor_head_entry_hash.map(hex::encode),
                    checkpoints: snap
                        .checkpoints
                        .iter()
                        .map(veil_server::AuditCheckpointRecord::to_dto)
                        .collect(),
                    chain_entries_segment: snap.chain_entries_segment,
                    has_more_entries: snap.has_more_entries,
                    has_more_checkpoints: snap.has_more_checkpoints,
                };
                verify_audit_checkpoint_snapshot_against_anchor(&resp, &vk_r, Some(&ext_r)).expect(
                    "REPEATABLE READ snapshot must be internally consistent under concurrency",
                );
                let _ = (&client_r, &base_r, &clock_r, &actor_r, &dev_r_id);
            }
        }));
    }
    for h in writer_handles {
        h.await.unwrap();
    }
    for h in reader_handles {
        h.await.unwrap();
    }

    // 4. DB-Writer Attack 1 (Tail Truncation): delete checkpoints > 1 and audit_log > cp1.head_seq.
    let cp1_head_seq = mock_s3.get_stored_checkpoint(1).await.unwrap().head_seq;
    sqlx::query("DELETE FROM audit_log_checkpoints WHERE checkpoint_id > 1")
        .execute(&isolated.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_log WHERE seq > $1")
        .bind(cp1_head_seq)
        .execute(&isolated.pool)
        .await
        .unwrap();

    let (trunc_st, trunc_val) = send_req(
        &client,
        &base_url,
        clock.as_ref(),
        Method::GET,
        &format!(
            "/v1/admin/audit-log/checkpoint?since_seq={}&anchor_checkpoint_id=3&since_checkpoint_id=3",
            ext_cp3.head_seq
        ),
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(trunc_st, StatusCode::OK, "truncated snapshot: {trunc_val}");
    let trunc_snap: AuditCheckpointSnapshotResponse = serde_json::from_value(trunc_val).unwrap();
    let trunc_err =
        verify_audit_checkpoint_snapshot_against_anchor(&trunc_snap, &vk, Some(&ext_cp3))
            .expect_err("tail truncation MUST trigger AuditRollbackDetected");
    assert_eq!(trunc_err.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // 5. DB-Writer Attack 2 (Full Table Rewrite with Valid Fresh Chain + Freshly Signed Checkpoints 1..3):
    sqlx::query("DELETE FROM audit_log_checkpoints")
        .execute(&isolated.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_log")
        .execute(&isolated.pool)
        .await
        .unwrap();

    let admin_uid = UserId::new(admin.user_id.clone()).unwrap();
    for k in 1..=6 {
        let ev = NewAuditEvent::new(
            clock.now(),
            admin_uid.clone(),
            "policy_rule_create",
            "allow",
            "REWRITTEN_HISTORY",
            json!({ "forged_round": k }),
        );
        let entry = state.audit_store.append_audit_event(ev).await.unwrap();
        let _ = state
            .audit_checkpoints
            .on_audit_event_appended(entry.seq, true)
            .await
            .unwrap();
    }

    let (rw_st, rw_val) = send_req(
        &client,
        &base_url,
        clock.as_ref(),
        Method::GET,
        &format!(
            "/v1/admin/audit-log/checkpoint?since_seq={}&anchor_checkpoint_id=3&since_checkpoint_id=3",
            ext_cp3.head_seq
        ),
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(rw_st, StatusCode::OK, "rewritten snapshot: {rw_val}");
    let rw_snap: AuditCheckpointSnapshotResponse = serde_json::from_value(rw_val).unwrap();
    let rw_err = verify_audit_checkpoint_snapshot_against_anchor(&rw_snap, &vk, Some(&ext_cp3))
        .expect_err("full table rewrite MUST trigger AuditRollbackDetected against WORM anchor");
    assert_eq!(rw_err.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // 6. DB-Writer Attack 3 (Mid-chain row tamper: UPDATE audit_log SET reason_code = 'FORGED' WHERE seq = 2):
    sqlx::query("UPDATE audit_log SET reason_code = 'FORGED' WHERE seq = 2")
        .execute(&isolated.pool)
        .await
        .unwrap();

    let (tamper_st, tamper_val) = send_req(
        &client,
        &base_url,
        clock.as_ref(),
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(
        tamper_st,
        StatusCode::CONFLICT,
        "mid-chain tamper must return 409: {tamper_val}"
    );
    assert_eq!(tamper_val["error"]["code"], AUDIT_ROLLBACK_DETECTED_CODE);

    let raw_entries = state.audit_store.list_audit_entries(None).await.unwrap();
    assert_eq!(
        verify_audit_chain_segment(&raw_entries, 1, GENESIS_AUDIT_HASH),
        Err(AuditChainViolation::EntryHashMismatch { seq: 2 })
    );

    srv_handle.abort();
    isolated.cleanup().await;
}

// ---------------------------------------------------------------------------
// Test 9: Verifier Hardening — Equivocation at Anchor ID, Missing Latest with
//         Non-Empty Checkpoints, and Unanchored Earlier Checkpoint Mismatch
// ---------------------------------------------------------------------------

#[tokio::test]
async fn snapshot_verifier_rejects_equivocation_missing_latest_and_unanchored_earlier_mismatch() {
    let clock = Arc::new(SubSecClock::new(1_770_070_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;
    let signer = srv.state.audit_checkpoints.signer();
    let vk = signer.verifying_key();
    let uid = UserId::new("u_verifier_hardening").unwrap();

    // Create 2 audit entries and 2 valid checkpoints (cp1 at seq 1, cp2 at seq 2).
    let e1 = srv
        .audit
        .append_audit_event(NewAuditEvent::new(
            clock.now(),
            uid.clone(),
            "admin_bootstrap",
            "allow",
            "OK",
            json!({ "step": 1 }),
        ))
        .await
        .unwrap();
    let cp1 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();

    clock.advance_secs(5);
    let e2 = srv
        .audit
        .append_audit_event(NewAuditEvent::new(
            clock.now(),
            uid,
            "policy_rule_create",
            "allow",
            "OK",
            json!({ "step": 2 }),
        ))
        .await
        .unwrap();
    let cp2 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();

    let ext2 = cp2.to_signed_audit_checkpoint();

    // (a) Equivocating latest_checkpoint at checkpoint_id == ext2.checkpoint_id with
    //     checkpoints = [] and anchor_checkpoint = Some(ext2) -> MUST return AuditRollbackDetected!
    let equivocating_cp2 = signer
        .sign_checkpoint(2, 1, [0x99; 32], [0x88; 32], clock.now())
        .unwrap();
    let equivocating_snap = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(equivocating_cp2.to_dto()),
        anchor_checkpoint: Some(cp2.to_dto()),
        anchor_head_entry_hash_hex: Some(hex::encode(e2.entry_hash)),
        checkpoints: Vec::new(),
        chain_entries_segment: Vec::new(),
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_equiv =
        verify_audit_checkpoint_snapshot_against_anchor(&equivocating_snap, vk, Some(&ext2))
            .expect_err("equivocating latest_checkpoint at anchor checkpoint_id must be rejected");
    assert_eq!(err_equiv.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (b) latest_checkpoint = None with non-empty checkpoints (external_anchor = None) -> Rejected!
    let missing_latest_snap = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: None,
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: None,
        checkpoints: vec![cp1.to_dto(), cp2.to_dto()],
        chain_entries_segment: vec![e1.clone(), e2.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_missing_latest =
        verify_audit_checkpoint_snapshot_against_anchor(&missing_latest_snap, vk, None)
            .expect_err("latest_checkpoint = None with non-empty checkpoints must be rejected");
    assert_eq!(err_missing_latest.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (c) Unanchored snapshot where earlier checkpoint (cp1) has a mismatched head_entry_hash
    //     vs chain_entries_segment while latest_checkpoint (cp2) matches e2 -> MUST be rejected!
    let forged_cp1 = signer
        .sign_checkpoint(1, e1.seq, [0xAA; 32], [0u8; 32], cp1.captured_at)
        .unwrap();
    let chained_cp2 = signer
        .sign_checkpoint(
            2,
            e2.seq,
            e2.entry_hash,
            forged_cp1.checkpoint_hash,
            cp2.captured_at,
        )
        .unwrap();
    let unanchored_mismatch_snap = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(chained_cp2.to_dto()),
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: None,
        checkpoints: vec![forged_cp1.to_dto(), chained_cp2.to_dto()],
        chain_entries_segment: vec![e1.clone(), e2.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_earlier = verify_audit_checkpoint_snapshot_against_anchor(
        &unanchored_mismatch_snap,
        vk,
        None,
    )
    .expect_err(
        "earlier checkpoint head_entry_hash mismatch in unanchored snapshot must be rejected",
    );
    assert_eq!(err_earlier.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (d) ATTACK G1: external_anchor = None with forged anchor_checkpoint (all-zero sig,
    //     head_seq = 9999, injected pq_signature_b64, forged anchor_head_entry_hash_hex) -> Rejected!
    let mut forged_anchor_dto = cp2.to_dto();
    forged_anchor_dto.head_seq = 9999;
    forged_anchor_dto.signature_b64 = BASE64_STANDARD.encode([0u8; 64]);
    forged_anchor_dto.pq_signature_b64 = Some(BASE64_STANDARD.encode([0xDE, 0xAD]));
    let attack_g1 = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: Some(forged_anchor_dto),
        anchor_head_entry_hash_hex: Some(hex::encode([0xFF; 32])),
        checkpoints: vec![cp1.to_dto(), cp2.to_dto()],
        chain_entries_segment: vec![e1.clone(), e2.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_g1 = verify_audit_checkpoint_snapshot_against_anchor(&attack_g1, vk, None)
        .expect_err("ATTACK G1: forged anchor_checkpoint with external_anchor=None must fail");
    assert_eq!(err_g1.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // Sub-case of G1: validly signed anchor_checkpoint with mismatched anchor_head_entry_hash_hex.
    let attack_g1_bad_anchor_hash = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: Some(cp1.to_dto()),
        anchor_head_entry_hash_hex: Some(hex::encode([0xFF; 32])),
        checkpoints: vec![cp1.to_dto(), cp2.to_dto()],
        chain_entries_segment: vec![e1.clone(), e2.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_g1_hash =
        verify_audit_checkpoint_snapshot_against_anchor(&attack_g1_bad_anchor_hash, vk, None)
            .expect_err("mismatched anchor_head_entry_hash_hex vs anchor_checkpoint must fail");
    assert_eq!(err_g1_hash.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (e) ATTACK G2: external_anchor = None with validly signed equivocating anchor_checkpoint
    //     contradicting snapshot.checkpoints / latest_checkpoint at same checkpoint_id -> Rejected!
    let attack_g2 = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: Some(equivocating_cp2.to_dto()),
        anchor_head_entry_hash_hex: Some(hex::encode(equivocating_cp2.head_entry_hash)),
        checkpoints: vec![cp1.to_dto(), cp2.to_dto()],
        chain_entries_segment: vec![e1.clone(), e2.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_g2 = verify_audit_checkpoint_snapshot_against_anchor(&attack_g2, vk, None).expect_err(
        "ATTACK G2: equivocating anchor_checkpoint with external_anchor=None must fail",
    );
    assert_eq!(err_g2.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (f) ATTACK G3: external_anchor = None with anchor_checkpoint = None, first_entry.seq == 1,
    //     and spurious anchor_head_entry_hash_hex (or malformed hex) -> Rejected!
    let attack_g3_spurious = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: Some(hex::encode([0xFF; 32])),
        checkpoints: vec![cp1.to_dto(), cp2.to_dto()],
        chain_entries_segment: vec![e1.clone(), e2.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_g3_spurious =
        verify_audit_checkpoint_snapshot_against_anchor(&attack_g3_spurious, vk, None).expect_err(
            "ATTACK G3: spurious anchor_head_entry_hash_hex at genesis seq 1 must fail",
        );
    assert_eq!(err_g3_spurious.code, AUDIT_ROLLBACK_DETECTED_CODE);

    let attack_g3_malformed = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: Some("not-valid-hex".to_owned()),
        checkpoints: vec![cp1.to_dto(), cp2.to_dto()],
        chain_entries_segment: Vec::new(),
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_g3_malformed =
        verify_audit_checkpoint_snapshot_against_anchor(&attack_g3_malformed, vk, None)
            .expect_err("ATTACK G3: malformed anchor_head_entry_hash_hex must fail");
    assert_eq!(err_g3_malformed.code, AUDIT_ROLLBACK_DETECTED_CODE);

    let attack_g3_empty_log_hash = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: 0,
        latest_checkpoint: None,
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: Some(hex::encode([0x11; 32])),
        checkpoints: Vec::new(),
        chain_entries_segment: Vec::new(),
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_g3_empty =
        verify_audit_checkpoint_snapshot_against_anchor(&attack_g3_empty_log_hash, vk, None)
            .expect_err("ATTACK G3: head_seq=0 with anchor_head_entry_hash_hex must fail");
    assert_eq!(err_g3_empty.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // (g) ATTACK H: external_anchor = None with head_seq = 0 and fabricated seq = 0 entry -> Rejected!
    let e0 = AuditLogEntry::from_event(
        0,
        GENESIS_AUDIT_HASH,
        NewAuditEvent::new(
            clock.now(),
            UserId::new("u_verifier_hardening").unwrap(),
            "policy_rule_create",
            "allow",
            "FABRICATED_SEQ_ZERO",
            json!({ "step": 0 }),
        ),
    );
    let attack_h = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: 0,
        latest_checkpoint: None,
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: None,
        checkpoints: Vec::new(),
        chain_entries_segment: vec![e0.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_h = verify_audit_checkpoint_snapshot_against_anchor(&attack_h, vk, None)
        .expect_err("ATTACK H: head_seq=0 with seq=0 entry in chain_entries_segment must fail");
    assert_eq!(err_h.code, AUDIT_ROLLBACK_DETECTED_CODE);

    let e1_after_e0 = AuditLogEntry::from_event(
        1,
        e0.entry_hash,
        NewAuditEvent::new(
            clock.now(),
            UserId::new("u_verifier_hardening").unwrap(),
            "policy_rule_create",
            "allow",
            "AFTER_SEQ_ZERO",
            json!({ "step": 1 }),
        ),
    );
    let attack_h_nonempty = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: 1,
        latest_checkpoint: None,
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: None,
        checkpoints: Vec::new(),
        chain_entries_segment: vec![e0, e1_after_e0],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_h_nonempty =
        verify_audit_checkpoint_snapshot_against_anchor(&attack_h_nonempty, vk, None)
            .expect_err("ATTACK H: non-positive seq=0 starting chain_entries_segment must fail");
    assert_eq!(err_h_nonempty.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // R2-H1 negative tests: unanchored (`external_anchor == None`) snapshots MUST reject
    // server-supplied `anchor_checkpoint` / `anchor_head_entry_hash_hex` attempting to waive
    // full genesis verification from seq=1 / checkpoint_id=1.
    let attack_r2_h1_tail_anchor_hash = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: Some(hex::encode(e2.prev_hash)),
        checkpoints: vec![cp2.to_dto()],
        chain_entries_segment: vec![e2.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_r2_h1_tail =
        verify_audit_checkpoint_snapshot_against_anchor(&attack_r2_h1_tail_anchor_hash, vk, None)
            .expect_err(
                "R2-H1: unanchored tail-only snapshot with anchor_head_entry_hash_hex must fail",
            );
    assert_eq!(err_r2_h1_tail.code, AUDIT_ROLLBACK_DETECTED_CODE);

    let attack_r2_h1_self_anchored_empty = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: Some(cp2.to_dto()),
        anchor_head_entry_hash_hex: Some(hex::encode(cp2.head_entry_hash)),
        checkpoints: vec![cp2.to_dto()],
        chain_entries_segment: Vec::new(),
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    let err_r2_h1_empty = verify_audit_checkpoint_snapshot_against_anchor(
        &attack_r2_h1_self_anchored_empty,
        vk,
        None,
    )
    .expect_err(
        "R2-H1: unanchored empty-segment snapshot with anchor_checkpoint==latest must fail",
    );
    assert_eq!(err_r2_h1_empty.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // Positive controls: valid empty snapshot and valid unanchored full-genesis snapshot
    // (no server-supplied anchor fields) both pass.
    let valid_empty = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: 0,
        latest_checkpoint: None,
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: None,
        checkpoints: Vec::new(),
        chain_entries_segment: Vec::new(),
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    verify_audit_checkpoint_snapshot_against_anchor(&valid_empty, vk, None).unwrap();

    let valid_unanchored_genesis = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: e2.seq,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: None,
        checkpoints: vec![cp1.to_dto(), cp2.to_dto()],
        chain_entries_segment: vec![e1, e2],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    verify_audit_checkpoint_snapshot_against_anchor(&valid_unanchored_genesis, vk, None).unwrap();
}

// ---------------------------------------------------------------------------
// Test 10: Worker Crash-Recovery Startup Flush & > 64 Backlog Drain
// ---------------------------------------------------------------------------

#[tokio::test]
async fn worker_startup_flush_drains_preexisting_and_over_64_backlog_without_stall() {
    let clock = Arc::new(SubSecClock::new(1_770_080_000, 0));
    let mock_s3 = MockWormS3Server::start("veil-startup-drain-worm").await;
    let mut env = s3_env(&mock_s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_INTERVAL_SECS".to_owned(),
        "300".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED".to_owned(),
        "true".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_GRACE_SECS".to_owned(),
        "60".to_owned(),
    );
    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;
    let uid = UserId::new("u_worker_drain").unwrap();

    // Part A: Persist 1 unanchored checkpoint BEFORE spawning worker (simulating crash recovery).
    srv.audit
        .append_audit_event(NewAuditEvent::new(
            clock.now(),
            uid.clone(),
            "admin_bootstrap",
            "allow",
            "CRASH_PREEXISTING",
            json!({}),
        ))
        .await
        .unwrap();
    let cp1 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .expect("checkpoint 1 persisted");
    assert_eq!(cp1.checkpoint_id, 1);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    // Spawn worker with interval_secs=300; do NOT fire any new events or advance timer.
    let (shutdown_tx_a, shutdown_rx_a) = watch::channel(false);
    let worker_a =
        spawn_audit_checkpoint_worker(Arc::clone(&srv.state.audit_checkpoints), shutdown_rx_a);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if srv
                .audit
                .list_unanchored_checkpoints(10)
                .await
                .unwrap()
                .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("worker must immediately drain pre-existing unanchored checkpoint on startup");

    let _ = shutdown_tx_a.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), worker_a).await;

    // Part B: Persist a > 64 backlog (70 unanchored checkpoints) while no worker is running,
    // then spawn worker with interval_secs=300 and verify ALL 70 drain in one startup wake cycle!
    for idx in 0..70_u64 {
        clock.advance_secs(1);
        srv.audit
            .append_audit_event(NewAuditEvent::new(
                clock.now(),
                uid.clone(),
                "policy_rule_create",
                "allow",
                "BACKLOG_TEST",
                json!({ "idx": idx }),
            ))
            .await
            .unwrap();
        let captured = srv
            .audit
            .persist_audit_checkpoint_if_needed(
                srv.state.audit_checkpoints.signer(),
                clock.now(),
                100,
                300,
                true,
            )
            .await
            .unwrap();
        assert!(captured.is_some());
    }
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(100)
            .await
            .unwrap()
            .len(),
        70
    );

    let (shutdown_tx_b, shutdown_rx_b) = watch::channel(false);
    let worker_b =
        spawn_audit_checkpoint_worker(Arc::clone(&srv.state.audit_checkpoints), shutdown_rx_b);

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if srv
                .audit
                .list_unanchored_checkpoints(100)
                .await
                .unwrap()
                .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect(
        "worker must drain all 70 (>64) unanchored checkpoints without stalling for interval_secs",
    );

    assert_eq!(mock_s3.puts().await.len(), 71);
    let _ = shutdown_tx_b.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), worker_b).await;
}

// ---------------------------------------------------------------------------
// Test 11: u64::MAX Duration Boundary Panic-Freedom & InMemoryAuditStore Parity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn u64_max_duration_boundaries_and_inmemory_audit_store_parity() {
    let clock = Arc::new(SubSecClock::new(1_770_090_000, 0));
    let mock_s3 = MockWormS3Server::start("veil-boundary-worm").await;
    let mut cfg = make_config(s3_env(&mock_s3));
    cfg.audit_checkpoint_fail_closed = true;
    cfg.audit_checkpoint_grace_secs = u64::MAX;
    cfg.audit_checkpoint_interval_secs = u64::MAX;

    let store = Arc::new(InMemoryAuditStore::new());
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let coordinator =
        AuditCheckpointCoordinator::from_config(&cfg, store.clone(), clock_dyn).unwrap();

    // Append 1 event -> persist_audit_checkpoint_if_needed with interval_secs = u64::MAX must NOT panic.
    let uid = UserId::new("u_boundary").unwrap();
    store
        .append_audit_event(NewAuditEvent::new(
            clock.now(),
            uid,
            "device_enroll",
            "allow",
            "BOUNDARY_TEST",
            json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(
        store
            .persist_audit_checkpoint_if_needed(
                coordinator.signer(),
                clock.now(),
                100,
                u64::MAX,
                false,
            )
            .await
            .unwrap(),
        None
    );

    // Force-capture 1 unanchored checkpoint, advance clock, and check ensure_anchoring_within_grace
    // with grace_secs = u64::MAX -> must return Ok(()) without panicking!
    let cp1 = coordinator
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .expect("checkpoint 1 persisted");
    assert_eq!(cp1.checkpoint_id, 1);
    clock.advance_secs(3_600);
    coordinator.ensure_anchoring_within_grace().await.unwrap();

    // InMemoryAuditStore trait parity with PostgresAuditStore:
    assert_eq!(store.list_unanchored_checkpoints(0).await.unwrap().len(), 0);
    assert_eq!(
        store
            .list_unanchored_checkpoints(usize::MAX)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        store
            .mark_checkpoint_anchored(u64::MAX, "s3://bucket/key", "{}")
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
    assert!(matches!(
        store
            .read_audit_checkpoint_snapshot(
                None,
                Some(u64::MAX),
                None,
                veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
                veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
            )
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
    assert!(matches!(
        store
            .read_audit_checkpoint_snapshot(
                None,
                None,
                Some(u64::MAX),
                veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
                veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
            )
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn round1_h1_h2_m1_m2_audit_checkpoint_hardening_regressions() {
    // --- H-1: Genesis verification & empty-segment bypass closure on server verifier ---
    let clock = Arc::new(SubSecClock::new(1_770_095_000, 0));
    let signer = AuditCheckpointSigner::from_config(&make_config(HashMap::from([
        (
            "VEIL_AUDIT_CHECKPOINT_SIGNING_KEY".to_owned(),
            "71".repeat(32),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_KEY_ID".to_owned(),
            "r1-ckpt-v1".to_owned(),
        ),
    ])))
    .unwrap();
    let vk = signer.verifying_key();
    let uid = UserId::new("u_r1_h1").unwrap();
    let e1 = AuditLogEntry::from_event(
        1,
        GENESIS_AUDIT_HASH,
        NewAuditEvent::new(
            clock.now(),
            uid.clone(),
            "policy_rule_create",
            "allow",
            "R1_1",
            json!({}),
        ),
    );
    clock.advance_secs(1);
    let e2 = AuditLogEntry::from_event(
        2,
        e1.entry_hash,
        NewAuditEvent::new(
            clock.now(),
            uid.clone(),
            "policy_rule_create",
            "allow",
            "R1_2",
            json!({}),
        ),
    );
    clock.advance_secs(1);
    let e3 = AuditLogEntry::from_event(
        3,
        e2.entry_hash,
        NewAuditEvent::new(
            clock.now(),
            uid,
            "policy_rule_create",
            "allow",
            "R1_3",
            json!({}),
        ),
    );
    let cp1 = signer
        .sign_checkpoint(1, 1, e1.entry_hash, [0u8; 32], clock.now())
        .unwrap();
    let cp2 = signer
        .sign_checkpoint(2, 3, e3.entry_hash, cp1.checkpoint_hash, clock.now())
        .unwrap();

    let valid_genesis = AuditCheckpointSnapshotResponse {
        checkpoint_verifying_key_b64: signer.verifying_key_b64(),
        signer_key_id: signer.key_id().to_owned(),
        head_seq: 3,
        latest_checkpoint: Some(cp2.to_dto()),
        anchor_checkpoint: None,
        anchor_head_entry_hash_hex: None,
        checkpoints: vec![cp1.to_dto(), cp2.to_dto()],
        chain_entries_segment: vec![e1.clone(), e2.clone(), e3.clone()],
        has_more_entries: false,
        has_more_checkpoints: false,
    };
    verify_audit_checkpoint_snapshot_against_anchor(&valid_genesis, vk, None).unwrap();

    // H-1a: Unanchored head_seq > 0 with empty chain_entries_segment -> MUST FAIL!
    let mut empty_unanchored = valid_genesis.clone();
    empty_unanchored.chain_entries_segment.clear();
    assert_eq!(
        verify_audit_checkpoint_snapshot_against_anchor(&empty_unanchored, vk, None)
            .unwrap_err()
            .code,
        AUDIT_ROLLBACK_DETECTED_CODE
    );

    // H-1b: Unanchored tail fragment starting at seq > 1 (previously accepted via tautological fallback!) -> MUST FAIL!
    let mut tail_only = valid_genesis.clone();
    tail_only.chain_entries_segment = vec![e3.clone()];
    assert_eq!(
        verify_audit_checkpoint_snapshot_against_anchor(&tail_only, vk, None)
            .unwrap_err()
            .code,
        AUDIT_ROLLBACK_DETECTED_CODE
    );

    // H-1c: Unanchored non-genesis checkpoints starting at checkpoint_id > 1 -> MUST FAIL!
    let mut non_genesis_cp = valid_genesis.clone();
    non_genesis_cp.checkpoints = vec![cp2.to_dto()];
    assert_eq!(
        verify_audit_checkpoint_snapshot_against_anchor(&non_genesis_cp, vk, None)
            .unwrap_err()
            .code,
        AUDIT_ROLLBACK_DETECTED_CODE
    );

    // H-1d: Anchored snapshot with anchor.head_seq < head_seq and EMPTY chain_entries_segment -> MUST FAIL!
    let ext1 = cp1.to_signed_audit_checkpoint();
    let mut anchored_empty = valid_genesis.clone();
    anchored_empty.anchor_checkpoint = Some(cp1.to_dto());
    anchored_empty.anchor_head_entry_hash_hex = Some(hex::encode(e1.entry_hash));
    anchored_empty.checkpoints = vec![cp2.to_dto()];
    anchored_empty.chain_entries_segment.clear();
    assert_eq!(
        verify_audit_checkpoint_snapshot_against_anchor(&anchored_empty, vk, Some(&ext1))
            .unwrap_err()
            .code,
        AUDIT_ROLLBACK_DETECTED_CODE
    );

    // H-2: Incomplete page (`has_more_entries` / `has_more_checkpoints`) rejected by single-snapshot verifier!
    let mut partial_entries = valid_genesis.clone();
    partial_entries.has_more_entries = true;
    assert_eq!(
        verify_audit_checkpoint_snapshot_against_anchor(&partial_entries, vk, None)
            .unwrap_err()
            .code,
        AUDIT_ROLLBACK_DETECTED_CODE
    );
    let mut partial_cps = valid_genesis;
    partial_cps.has_more_checkpoints = true;
    assert_eq!(
        verify_audit_checkpoint_snapshot_against_anchor(&partial_cps, vk, None)
            .unwrap_err()
            .code,
        AUDIT_ROLLBACK_DETECTED_CODE
    );

    // --- H-2: HTTP bounded pagination & query param validation on GET /v1/admin/audit-log/checkpoint ---
    let env = HashMap::from([(
        "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
        "2".to_owned(),
    )]);
    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;
    let admin = provision_direct_account(
        &srv.state,
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        "r1_h2_admin",
        "StrongAdminPass!123",
        AccountRole::Admin,
    )
    .await;
    let admin_dev = enroll_device(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        &admin,
        "dev_r1_h2_admin",
    )
    .await;
    // Generate enough audit entries & checkpoints to require multiple bounded pages.
    for i in 0..7u32 {
        clock.advance_secs(1);
        srv.audit
            .append_audit_event(NewAuditEvent::new(
                clock.now(),
                UserId::new(&admin.user_id).unwrap(),
                "policy_rule_create",
                "allow",
                format!("H2_PAGE_{i}"),
                json!({}),
            ))
            .await
            .unwrap();
        let _ = srv
            .state
            .audit_checkpoints
            .capture_checkpoint_if_needed(false)
            .await
            .unwrap();
    }

    // Invalid limits (`0` and `> 5_000`) -> 400 INVALID_QUERY_PARAM!
    for bad_query in [
        "/v1/admin/audit-log/checkpoint?limit=0",
        "/v1/admin/audit-log/checkpoint?limit=5001",
        "/v1/admin/audit-log/checkpoint?checkpoints_limit=0",
        "/v1/admin/audit-log/checkpoint?checkpoints_limit=5001",
    ] {
        let (st, body) = send_req(
            &srv.client,
            &srv.base_url,
            srv.clock.as_ref(),
            Method::GET,
            bad_query,
            Some(&admin),
            true,
            Some(&admin_dev),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_query} -> {body}");
        assert_eq!(body["error"]["code"], "INVALID_QUERY_PARAM");
    }

    // Valid bounded pagination (`limit=2&checkpoints_limit=1`) returns has_more_* = true!
    let (st, page1) = send_req(
        &srv.client,
        &srv.base_url,
        srv.clock.as_ref(),
        Method::GET,
        "/v1/admin/audit-log/checkpoint?limit=2&checkpoints_limit=1",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{page1}");
    assert_eq!(page1["chain_entries_segment"].as_array().unwrap().len(), 2);
    assert_eq!(page1["checkpoints"].as_array().unwrap().len(), 1);
    assert_eq!(page1["has_more_entries"], true);
    assert_eq!(page1["has_more_checkpoints"], true);

    // --- M-1: Pre-upload checkpoint integrity verification refuses forged/tampered DB row with 0 S3 PUTs ---
    let mock_s3 = MockWormS3Server::start("veil-r1-m1-worm").await;
    let mut s3_cfg_env = s3_env(&mock_s3);
    s3_cfg_env.insert(
        "VEIL_AUDIT_CHECKPOINT_S3_FORCE_PATH_STYLE".to_owned(),
        "true".to_owned(),
    );
    let s3_srv = ServerFixture::spawn(s3_cfg_env, Arc::clone(&clock)).await;
    s3_srv
        .audit
        .append_audit_event(NewAuditEvent::new(
            clock.now(),
            UserId::new("u_m1_test").unwrap(),
            "device_enroll",
            "allow",
            "M1_TEST",
            json!({}),
        ))
        .await
        .unwrap();
    // Persist checkpoint 1 signed by a DIFFERENT (rogue/compromised DB writer) Ed25519 key directly into the store.
    let rogue_signer = AuditCheckpointSigner::from_config(&make_config(HashMap::from([
        (
            "VEIL_AUDIT_CHECKPOINT_SIGNING_KEY".to_owned(),
            "99".repeat(32),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_KEY_ID".to_owned(),
            "rogue-ckpt".to_owned(),
        ),
    ])))
    .unwrap();
    let _ = s3_srv
        .audit
        .persist_audit_checkpoint_if_needed(&rogue_signer, clock.now(), 1, 1, true)
        .await
        .unwrap()
        .expect("rogue cp1 persisted");
    // Now flush using the legitimate coordinator -> MUST detect signature mismatch BEFORE any WORM S3 PUT!
    let report = s3_srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(
        report.conflicts, 1,
        "tampered/forged checkpoint must count as conflict"
    );
    assert_eq!(
        report.anchored, 0,
        "tampered/forged checkpoint must NOT be marked anchored"
    );
    assert_eq!(
        mock_s3.puts().await.len(),
        0,
        "M-1: tampered/forged checkpoint MUST be refused BEFORE any WORM S3 PUT!"
    );

    // --- M-2: Witness webhook URL with query string / fragment / userinfo MUST be rejected ---
    for bad_url in [
        "https://witness.example.com/anchor?api_key=supersecret",
        "https://witness.example.com/anchor#frag",
        "https://user:pass@witness.example.com/anchor",
    ] {
        let mut w_env: HashMap<String, String> = HashMap::from([
            ("VEIL_TOTP_ENCRYPTION_KEY".to_owned(), "5a".repeat(32)),
            ("VEIL_CAPABILITY_SIGNING_KEY".to_owned(), "6b".repeat(32)),
            (
                "VEIL_AUDIT_CHECKPOINT_WITNESS_URL".to_owned(),
                bad_url.to_owned(),
            ),
        ]);
        let cfg_res = ServerConfig::from_lookup(|k| w_env.get(k).cloned());
        assert!(
            cfg_res.is_err(),
            "M-2: witness URL `{bad_url}` must be rejected at config load"
        );
        w_env.clear();
    }
}
