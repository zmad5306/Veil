//! Opaque-box 4-tier E2E test suite for GitHub Issue #185 (ADR-005 Story 4) — Suite `S2`:
//! - `F4` (Audit): `InMemoryAuditStore` checkpoint persistence, unanchored listing & deduplication
//! - `F5` (Audit Config): Dedicated checkpoint signing key, S3 WORM / witness sink config, `Debug` secret redaction & fail-closed parsing
//! - `F16`: Two-Phase Persist-Then-Anchor audit checkpointing (`interval_events`, high-severity, `interval_secs`, S3 Object Lock WORM `If-None-Match: *` + `SigV4`, witness webhook, grace-window `503 AUDIT_ANCHORING_UNAVAILABLE`, fail-open accumulation, `truncate_to_micros`)
//! - `F17`: `verify_audit_chain_segment` & `GET /v1/admin/audit-log/checkpoint` authz/query/snapshot checks
//! - Tier 3 & Tier 4 scenarios (`T3-08`, `T3-09`, `T4-05`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::HashMap;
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
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::JoinHandle;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_core::UserId;
use veil_core::crypto::{
    Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, HybridClientKeyPair,
    MemoryLockPolicy, SignedAuditCheckpoint, sha256_digest, verify_audit_checkpoint,
    verify_audit_checkpoint_transition,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768, build_device_self_pop_transcript,
    build_http_dpop_transcript, canonicalize_dpop_path_and_query,
};
use veil_core::error::CoreError;
use veil_server::auth::hash_password_argon2id;
use veil_server::store::AccountRecord;
use veil_server::{
    AUDIT_ANCHORING_UNAVAILABLE_CODE, AccountRole, AccountStatus, AppState, Argon2Config,
    AuditChainViolation, AuditCheckpointSigner, AuditCheckpointSnapshotResponse, AuditLogEntry,
    AuditStore as _, BOOTSTRAP_TOKEN_HEADER, Clock, DEVICE_ID_HEADER, DPOP_HEADER,
    ExchangeSessionManager, GENESIS_AUDIT_HASH, InMemoryAuditStore, InMemoryDpopNonceStore,
    InMemoryIdentityStore, NewAuditEvent, STEP_UP_HEADER, ServerConfig,
    build_audit_checkpoint_sink_from_config, build_router, spawn_audit_checkpoint_worker,
    truncate_to_micros, verify_audit_chain, verify_audit_chain_segment,
    verify_audit_checkpoint_snapshot_against_anchor,
};

const BOOTSTRAP_SECRET: &str = "s2_story185_audit_checkpoint_bootstrap_0123456789";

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
    put_notify: Arc<Notify>,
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
            put_notify: Arc::new(Notify::new()),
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

    let (hold_handles, put_notify) = {
        let mut guard = state.lock().await;
        guard.puts.push(captured);
        let hold = match &guard.mode {
            MockS3Mode::HoldUntilReleased {
                put_started,
                release_put,
            } => Some((Arc::clone(put_started), Arc::clone(release_put))),
            _ => None,
        };
        (hold, Arc::clone(&guard.put_notify))
    };
    put_notify.notify_waiters();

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
        MockS3Mode::TamperedPreexisting412 { .. } => (
            AxumStatusCode::PRECONDITION_FAILED,
            [("etag", "\"tampered-etag\"")],
            "precondition failed".to_owned(),
        ),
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
    if let MockS3Mode::TamperedPreexisting412 { forged_body } = &guard.mode {
        return (
            AxumStatusCode::OK,
            [("etag", "\"tampered-etag\"")],
            forged_body.clone(),
        );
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
// Server & Actor Helpers
// ---------------------------------------------------------------------------

fn base_env() -> HashMap<String, String> {
    HashMap::from([
        (
            "VEIL_ALLOW_INSECURE_DEV_DEFAULTS".to_owned(),
            "true".to_owned(),
        ),
        ("VEIL_TOTP_ENCRYPTION_KEY".to_owned(), "5a".repeat(32)),
        ("VEIL_CAPABILITY_SIGNING_KEY".to_owned(), "6b".repeat(32)),
        (
            "VEIL_AUDIT_CHECKPOINT_SIGNING_KEY".to_owned(),
            "7c".repeat(32),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_KEY_ID".to_owned(),
            "s2-audit-ckpt-v1".to_owned(),
        ),
        (
            "VEIL_ADMIN_BOOTSTRAP_TOKEN".to_owned(),
            BOOTSTRAP_SECRET.to_owned(),
        ),
        ("VEIL_REQUIRE_DEVICE_POP".to_owned(), "true".to_owned()),
    ])
}

fn s3_env(s3: &MockWormS3Server) -> HashMap<String, String> {
    HashMap::from([
        (
            "VEIL_AUDIT_CHECKPOINT_S3_ENDPOINT".to_owned(),
            s3.endpoint.clone(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_BUCKET".to_owned(),
            s3.bucket.clone(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_REGION".to_owned(),
            "us-east-1".to_owned(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_ACCESS_KEY_ID".to_owned(),
            "AKIAVEILTEST000001".to_owned(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_SECRET_ACCESS_KEY".to_owned(),
            "super-secret-worm-key-do-not-leak-012345".to_owned(),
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

fn make_config(extra: HashMap<String, String>) -> ServerConfig {
    let mut env = base_env();
    env.extend(extra);
    let mut cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
    cfg.argon2 = Argon2Config::fast_for_tests();
    cfg.auth_rate_limit_max_requests = 10_000;
    cfg
}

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
            identity,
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
    access_token: String,
    step_up_token: String,
    totp_secret: String,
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
    clock: &SubSecClock,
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

async fn provision_actor(
    srv: &ServerFixture,
    username: &str,
    password: &str,
    is_admin: bool,
) -> (Actor, DeviceBundle) {
    if is_admin {
        let resp = srv
            .client
            .post(format!("{}/v1/admin/bootstrap", srv.base_url))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    } else {
        let resp = srv
            .client
            .post(format!("{}/v1/auth/register", srv.base_url))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    let login_resp = srv
        .client
        .post(format!("{}/v1/auth/login", srv.base_url))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json: Value = login_resp.json().await.unwrap();
    let user_id = login_json["user_id"].as_str().unwrap().to_owned();
    let access_token = login_json["access_token"].as_str().unwrap().to_owned();

    let enroll_resp = srv
        .client
        .post(format!("{}/v1/auth/totp/enroll", srv.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "current_password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_resp.status(), StatusCode::OK);
    let enroll_json: Value = enroll_resp.json().await.unwrap();
    let secret = enroll_json["secret_base32"].as_str().unwrap().to_owned();

    let code = totp_code_at(&secret, u64::try_from(srv.clock.now().timestamp()).unwrap());
    let confirm_resp = srv
        .client
        .post(format!("{}/v1/auth/totp/confirm", srv.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm_resp.status(), StatusCode::OK);
    let confirm_json: Value = confirm_resp.json().await.unwrap();
    let step_up_token = confirm_json["step_up_token"].as_str().unwrap().to_owned();

    let actor = Actor {
        access_token,
        step_up_token,
        totp_secret: secret,
    };

    let dev_id = format!("dev_{username}_{}", Uuid::new_v4().simple());
    let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let dpk_bytes = *dsk.verifying_key().unwrap().as_bytes();
    let x25519_pk = *kem.public_key().x25519.as_bytes();
    let mlkem_pk = kem.public_key().ml_kem_768.as_bytes();
    let now_ts = srv.clock.now().timestamp();
    let nonce: [u8; 16] = *Uuid::new_v4().as_bytes();
    let self_pop = build_device_self_pop_transcript(
        &user_id,
        &dev_id,
        DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
        &x25519_pk,
        mlkem_pk,
        &dpk_bytes,
        &sha256_digest(actor.access_token.as_bytes()),
        &sha256_digest(actor.step_up_token.as_bytes()),
        now_ts,
        &nonce,
    );
    let sig = dsk.sign(&self_pop).unwrap();

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/devices/enroll",
        Some(&actor),
        true,
        None,
        Some(json!({
            "device_id": dev_id,
            "algorithm": "x25519-mlkem768",
            "public_key_b64": BASE64_STANDARD.encode(x25519_pk),
            "public_key_mlkem768_b64": BASE64_STANDARD.encode(mlkem_pk),
            "public_key_ed25519_b64": BASE64_STANDARD.encode(dpk_bytes),
            "device_self_pop_ts_unix_secs": now_ts,
            "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
            "device_self_pop_sig_b64": BASE64_STANDARD.encode(sig.as_bytes()),
            "label": "s2-dev",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "enroll device failed: {body}");

    (
        actor,
        DeviceBundle {
            device_id: dev_id,
            dsk,
        },
    )
}

async fn append_synthetic_events(store: &InMemoryAuditStore, clock: &SubSecClock, count: usize) {
    for i in 0..count {
        let ev = NewAuditEvent::new(
            clock.now(),
            UserId::new("usr_synth").unwrap(),
            format!("synthetic_event_{i}"),
            "allow",
            "OK",
            json!({}),
        );
        store.append_audit_event(ev).await.unwrap();
    }
}

// ===========================================================================
// F4 (Audit) — InMemoryAuditStore Parity & Boundaries
// ===========================================================================

#[tokio::test]
async fn t1_f04_04_inmemory_audit_store_persists_lists_unanchored_and_marks_anchored() {
    let store = InMemoryAuditStore::new();
    let clock = SubSecClock::new(1_770_000_000, 0);
    let cfg = make_config(HashMap::new());
    let signer = AuditCheckpointSigner::from_config(&cfg).unwrap();

    append_synthetic_events(&store, &clock, 3).await;
    let c1 = store
        .persist_audit_checkpoint_if_needed(&signer, clock.now(), 100, 300, true)
        .await
        .unwrap()
        .expect("checkpoint 1 persisted");
    assert_eq!(c1.checkpoint_id, 1);
    assert_eq!(c1.head_seq, 3);
    assert!(c1.external_anchor_uri.is_none());

    clock.advance_secs(10);
    append_synthetic_events(&store, &clock, 2).await;
    let c2 = store
        .persist_audit_checkpoint_if_needed(&signer, clock.now(), 100, 300, true)
        .await
        .unwrap()
        .expect("checkpoint 2 persisted");
    assert_eq!(c2.checkpoint_id, 2);
    assert_eq!(c2.head_seq, 5);
    assert_eq!(c2.prev_checkpoint_hash, c1.checkpoint_hash);

    // Unanchored listed in ascending checkpoint_id order
    let unanchored = store.list_unanchored_checkpoints(10).await.unwrap();
    assert_eq!(unanchored.len(), 2);
    assert_eq!(unanchored[0].checkpoint_id, 1);
    assert_eq!(unanchored[1].checkpoint_id, 2);

    // Mark checkpoint 1 anchored; only checkpoint 2 remains unanchored
    assert!(
        store
            .mark_checkpoint_anchored(1, "s3://worm/ckpt_1.json", "{\"etag\":\"e1\"}")
            .await
            .unwrap()
    );
    let remaining = store.list_unanchored_checkpoints(10).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].checkpoint_id, 2);
}

#[tokio::test]
async fn t2_f04_04_inmemory_audit_store_rejects_duplicate_head_seq_and_preserves_micros() {
    let store = InMemoryAuditStore::new();
    let clock = SubSecClock::new(1_770_000_100, 987_654_321);
    let cfg = make_config(HashMap::new());
    let signer = AuditCheckpointSigner::from_config(&cfg).unwrap();

    append_synthetic_events(&store, &clock, 2).await;
    let c1 = store
        .persist_audit_checkpoint_if_needed(&signer, clock.now(), 100, 300, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c1.captured_at, truncate_to_micros(clock.now()));
    assert_eq!(c1.captured_at.timestamp_subsec_nanos() % 1000, 0);

    // Calling again at same head_seq (even with force=true) MUST NOT produce duplicate head_seq
    let dup = store
        .persist_audit_checkpoint_if_needed(&signer, clock.now(), 1, 1, true)
        .await
        .unwrap();
    assert!(
        dup.is_none(),
        "same head_seq must cleanly no-op without duplicate row"
    );
}

#[tokio::test]
async fn t2_f04_05_inmemory_audit_store_empty_and_idle_no_op() {
    let store = InMemoryAuditStore::new();
    let clock = SubSecClock::new(1_770_000_200, 0);
    let cfg = make_config(HashMap::new());
    let signer = AuditCheckpointSigner::from_config(&cfg).unwrap();

    // Empty audit_log -> Ok(None)
    assert!(
        store
            .persist_audit_checkpoint_if_needed(&signer, clock.now(), 1, 1, true)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.list_unanchored_checkpoints(10).await.unwrap(),
        Vec::new()
    );

    // After 1 event + capture, idle tick -> Ok(None)
    append_synthetic_events(&store, &clock, 1).await;
    assert!(
        store
            .persist_audit_checkpoint_if_needed(&signer, clock.now(), 1, 1, true)
            .await
            .unwrap()
            .is_some()
    );
    clock.advance_secs(500);
    assert!(
        store
            .persist_audit_checkpoint_if_needed(&signer, clock.now(), 1, 1, false)
            .await
            .unwrap()
            .is_none()
    );
}

// ===========================================================================
// F5 (Audit Config) — Dedicated Key, Sinks, Redaction & Fail-Closed Parsing
// ===========================================================================

#[test]
fn t1_f05_03_audit_checkpoint_signing_key_and_key_id_distinct_from_capability_key() {
    let cfg = make_config(HashMap::from([
        (
            "VEIL_AUDIT_CHECKPOINT_SIGNING_KEY".to_owned(),
            "9f".repeat(32),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_KEY_ID".to_owned(),
            "prod-audit-key-2026".to_owned(),
        ),
    ]));
    let signer1 = AuditCheckpointSigner::from_config(&cfg).unwrap();
    let signer2 = AuditCheckpointSigner::from_config(&cfg).unwrap();
    assert_eq!(signer1.key_id(), "prod-audit-key-2026");
    assert_eq!(
        signer1.verifying_key().as_bytes(),
        signer2.verifying_key().as_bytes(),
        "deterministic seed must produce identical verifying key"
    );
    let cap_signer = veil_server::CapabilitySigner::from_config(&cfg).unwrap();
    assert_ne!(
        signer1.verifying_key().as_bytes(),
        cap_signer.verifying_key().as_bytes(),
        "audit checkpoint signing key must be distinct from capability signing key"
    );
}

#[tokio::test]
async fn t1_f05_04_s3_worm_and_witness_sink_configs_parse_and_build_sinks() {
    let s3 = MockWormS3Server::start("veil-cfg-worm").await;
    let witness = MockWitnessServer::start().await;

    let mut env = s3_env(&s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_WITNESS_URL".to_owned(),
        witness.url.clone(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_WITNESS_BEARER_TOKEN".to_owned(),
        "witness-bearer-token-xyz".to_owned(),
    );
    let cfg = make_config(env);
    assert!(cfg.has_external_audit_sink());
    let clock: Arc<dyn Clock> = Arc::new(SubSecClock::new(1_770_000_000, 0));
    let sink = build_audit_checkpoint_sink_from_config(&cfg, &clock)
        .unwrap()
        .expect("composite S3+Witness sink must be constructed");
    assert_ne!(format!("{sink:?}"), "");
}

#[tokio::test]
async fn t1_f05_05_server_config_debug_redacts_audit_signing_key_s3_secret_and_witness_token() {
    let s3 = MockWormS3Server::start("veil-redact-worm").await;
    let witness = MockWitnessServer::start().await;
    let audit_seed_hex = "a1b2c3d4".repeat(8);
    let s3_access = "AKIASECRETACCESS9999";
    let s3_secret = "ULTRA_SECRET_S3_KEY_MUST_BE_REDACTED_987654";
    let witness_token = "ULTRA_SECRET_WITNESS_TOKEN_MUST_BE_REDACTED_12345";

    let mut env = s3_env(&s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_SIGNING_KEY".to_owned(),
        audit_seed_hex.clone(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_S3_ACCESS_KEY_ID".to_owned(),
        s3_access.to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_S3_SECRET_ACCESS_KEY".to_owned(),
        s3_secret.to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_WITNESS_URL".to_owned(),
        witness.url.clone(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_WITNESS_BEARER_TOKEN".to_owned(),
        witness_token.to_owned(),
    );

    let cfg = make_config(env);
    let dbg_str = format!("{cfg:?}");
    assert!(
        !dbg_str.contains(&audit_seed_hex),
        "Debug leaked audit signing key!"
    );
    assert!(!dbg_str.contains(s3_access), "Debug leaked S3 access key!");
    assert!(!dbg_str.contains(s3_secret), "Debug leaked S3 secret key!");
    assert!(
        !dbg_str.contains(witness_token),
        "Debug leaked witness bearer token!"
    );
}

#[test]
fn t2_f05_02_audit_checkpoint_fail_closed_invalid_bool_fails_closed() {
    for bad in ["maybe", "2", "on", "enabled"] {
        let mut env = base_env();
        env.insert(
            "VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED".to_owned(),
            bad.to_owned(),
        );
        let err = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidConfig(_)),
            "bad={bad}: {err:?}"
        );
    }
}

#[test]
fn t2_f05_03_audit_checkpoint_signing_key_malformed_zero_or_same_as_cap_key_fails_closed() {
    for bad_key in [
        "7c".repeat(31), // 62 hex chars
        "zz".repeat(32), // non-hex
        "00".repeat(32), // all-zero seed
        "6b".repeat(32), // equal to VEIL_CAPABILITY_SIGNING_KEY!
    ] {
        let mut env = base_env();
        env.insert(
            "VEIL_AUDIT_CHECKPOINT_SIGNING_KEY".to_owned(),
            bad_key.clone(),
        );
        let err = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidConfig(_)),
            "bad_key={bad_key} must fail closed"
        );
    }
}

#[test]
fn t2_f05_04_audit_checkpoint_zero_negative_non_numeric_intervals_fail_closed() {
    for (var, bad_val) in [
        ("VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS", "0"),
        ("VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS", "-5"),
        ("VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS", "abc"),
        ("VEIL_AUDIT_CHECKPOINT_INTERVAL_SECS", "0"),
        ("VEIL_AUDIT_CHECKPOINT_INTERVAL_SECS", "-1"),
        ("VEIL_AUDIT_CHECKPOINT_GRACE_SECS", "0"),
        ("VEIL_AUDIT_CHECKPOINT_GRACE_SECS", "NaN"),
    ] {
        let mut env = base_env();
        env.insert(var.to_owned(), bad_val.to_owned());
        let err = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidConfig(_)),
            "{var}={bad_val} must fail closed"
        );
    }
}

#[test]
fn t2_f05_05_incomplete_sink_config_or_fail_closed_without_sink_fails_closed() {
    // 1. Partial S3 config (bucket set without endpoint/credentials)
    let mut env1 = base_env();
    env1.insert(
        "VEIL_AUDIT_CHECKPOINT_S3_BUCKET".to_owned(),
        "veil-bucket".to_owned(),
    );
    assert!(matches!(
        ServerConfig::from_lookup(|k| env1.get(k).cloned()),
        Err(CoreError::InvalidConfig(_))
    ));

    // 2. Non-loopback plain HTTP witness URL
    let mut env2 = base_env();
    env2.insert(
        "VEIL_AUDIT_CHECKPOINT_WITNESS_URL".to_owned(),
        "http://example.com/witness".to_owned(),
    );
    assert!(matches!(
        ServerConfig::from_lookup(|k| env2.get(k).cloned()),
        Err(CoreError::InvalidConfig(_))
    ));

    // 3. Witness bearer token without witness URL
    let mut env3 = base_env();
    env3.insert(
        "VEIL_AUDIT_CHECKPOINT_WITNESS_BEARER_TOKEN".to_owned(),
        "orphan-token".to_owned(),
    );
    assert!(matches!(
        ServerConfig::from_lookup(|k| env3.get(k).cloned()),
        Err(CoreError::InvalidConfig(_))
    ));

    // 4. VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED=true without any external sink configured
    let mut env4 = base_env();
    env4.insert(
        "VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED".to_owned(),
        "true".to_owned(),
    );
    assert!(matches!(
        ServerConfig::from_lookup(|k| env4.get(k).cloned()),
        Err(CoreError::InvalidConfig(_))
    ));
}

// ===========================================================================
// F16 — Two-Phase Persist-Then-Anchor Audit Checkpointing (Tier 1 & Tier 2)
// ===========================================================================

#[tokio::test]
async fn t1_f16_01_phase_a_persists_checkpoint_on_interval_events_with_null_anchor() {
    let clock = Arc::new(SubSecClock::new(1_770_010_000, 654_321_999));
    let s3 = MockWormS3Server::start("veil-f16-01").await;
    let mut env = s3_env(&s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
        "4".to_owned(),
    );
    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;

    append_synthetic_events(&srv.audit, &clock, 3).await;
    assert!(
        srv.state
            .audit_checkpoints
            .capture_checkpoint_if_needed(false)
            .await
            .unwrap()
            .is_none(),
        "3 < interval_events=4 must not capture yet"
    );

    append_synthetic_events(&srv.audit, &clock, 1).await;
    let rec = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(false)
        .await
        .unwrap()
        .expect("reaching 4 events must persist checkpoint 1");
    assert_eq!(rec.checkpoint_id, 1);
    assert_eq!(rec.head_seq, 4);
    assert_eq!(rec.prev_checkpoint_hash, [0u8; 32]);
    assert_eq!(rec.captured_at, truncate_to_micros(clock.now()));
    assert!(
        rec.external_anchor_uri.is_none(),
        "Phase A must persist external_anchor_uri = NULL with zero network I/O"
    );
    assert!(s3.puts().await.is_empty(), "Phase A must perform 0 S3 PUTs");
}

#[tokio::test]
async fn t1_f16_02_phase_a_triggers_on_high_severity_event_and_interval_secs() {
    let clock = Arc::new(SubSecClock::new(1_770_020_000, 0));
    let srv = ServerFixture::spawn(
        HashMap::from([
            (
                "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
                "1000".to_owned(),
            ),
            (
                "VEIL_AUDIT_CHECKPOINT_INTERVAL_SECS".to_owned(),
                "30".to_owned(),
            ),
        ]),
        Arc::clone(&clock),
    )
    .await;

    // 1. High-severity event (admin_bootstrap) immediately triggers checkpoint 1!
    let (_admin, _dev) = provision_actor(&srv, "admin_hi", "AdminPass123!@#", true).await;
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
    let ckpt1 = snap1
        .latest_checkpoint
        .expect("admin_bootstrap high-severity event must immediately trigger checkpoint 1");
    assert_eq!(ckpt1.checkpoint_id, 1);

    // 2. Append 1 normal event, advance clock >= interval_secs (30s) -> interval_secs captures checkpoint 2!
    clock.advance_secs(31);
    append_synthetic_events(&srv.audit, &clock, 1).await;
    let ckpt2 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(false)
        .await
        .unwrap()
        .expect("interval_secs elapsed with new events must capture checkpoint 2");
    assert_eq!(ckpt2.checkpoint_id, 2);
    assert_eq!(ckpt2.prev_checkpoint_hash, ckpt1.checkpoint_hash);
}

#[tokio::test]
async fn t1_f16_03_phase_b_outbox_anchors_to_s3_worm_with_if_none_match_object_lock_sigv4() {
    let clock = Arc::new(SubSecClock::new(1_770_030_000, 0));
    let s3 = MockWormS3Server::start("veil-worm-f16").await;
    let srv = ServerFixture::spawn(s3_env(&s3), Arc::clone(&clock)).await;

    append_synthetic_events(&srv.audit, &clock, 2).await;
    let rec = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();

    let report = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(report.attempted, 1);
    assert_eq!(report.anchored, 1);
    assert_eq!(report.conflicts, 0);
    assert_eq!(report.failures, 0);

    let puts = s3.puts().await;
    assert_eq!(puts.len(), 1);
    let p = &puts[0];
    assert_eq!(
        p.key,
        "veil-worm-f16/audit-checkpoints/ckpt_00000000000000000001.json"
    );
    assert_eq!(p.if_none_match.as_deref(), Some("*"));
    assert_eq!(p.object_lock_mode.as_deref(), Some("COMPLIANCE"));
    assert!(p.retain_until.is_some());
    assert!(
        p.authorization
            .as_deref()
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 ")),
        "expected AWS SigV4 Authorization header: {:?}",
        p.authorization
    );
    assert!(p.content_sha256.is_some());
    assert!(p.checksum_sha256.is_some());
    assert_eq!(p.content_type.as_deref(), Some("application/json"));

    let stored: SignedAuditCheckpoint = serde_json::from_slice(&p.body).unwrap();
    assert_eq!(stored.checkpoint_hash, rec.checkpoint_hash);
    verify_audit_checkpoint(
        &stored,
        srv.state.audit_checkpoints.signer().verifying_key(),
    )
    .unwrap();

    // DB row now has external_anchor_uri & receipt populated
    assert_eq!(
        srv.audit.list_unanchored_checkpoints(10).await.unwrap(),
        Vec::new()
    );
    let snap = srv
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
    let latest = snap.latest_checkpoint.unwrap();
    assert!(latest.external_anchor_uri.is_some());
    assert!(latest.external_anchor_receipt.is_some());
}

#[tokio::test]
async fn t1_f16_04_phase_b_outbox_anchors_to_witness_webhook_and_persists_receipt() {
    let clock = Arc::new(SubSecClock::new(1_770_040_000, 0));
    let witness = MockWitnessServer::start().await;
    let srv = ServerFixture::spawn(
        HashMap::from([
            (
                "VEIL_AUDIT_CHECKPOINT_WITNESS_URL".to_owned(),
                witness.url.clone(),
            ),
            (
                "VEIL_AUDIT_CHECKPOINT_WITNESS_BEARER_TOKEN".to_owned(),
                "wit-tok-secret-42".to_owned(),
            ),
        ]),
        Arc::clone(&clock),
    )
    .await;

    append_synthetic_events(&srv.audit, &clock, 3).await;
    let _rec = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();

    let report = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(report.anchored, 1);

    let posts = witness.posts().await;
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0].authorization.as_deref(),
        Some("Bearer wit-tok-secret-42")
    );
    let posted_ckpt: SignedAuditCheckpoint = serde_json::from_slice(&posts[0].body).unwrap();
    verify_audit_checkpoint(
        &posted_ckpt,
        srv.state.audit_checkpoints.signer().verifying_key(),
    )
    .unwrap();

    let snap = srv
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
    let latest = snap.latest_checkpoint.unwrap();
    assert!(latest.external_anchor_uri.as_deref().is_some());
    assert!(
        latest
            .external_anchor_receipt
            .as_deref()
            .is_some_and(|r| r.contains("wit-000001"))
    );
}

#[tokio::test]
async fn t1_f16_05_sequential_checkpoints_chain_prev_hash_and_anchor_in_order() {
    let clock = Arc::new(SubSecClock::new(1_770_050_000, 0));
    let s3 = MockWormS3Server::start("veil-seq-worm").await;
    let srv = ServerFixture::spawn(s3_env(&s3), Arc::clone(&clock)).await;
    let vk: Ed25519VerifyingKey = *srv.state.audit_checkpoints.signer().verifying_key();

    for step in 1u64..=3 {
        clock.advance_secs(5);
        append_synthetic_events(&srv.audit, &clock, 2).await;
        let rec = srv
            .state
            .audit_checkpoints
            .capture_checkpoint_if_needed(true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.checkpoint_id, step);
    }

    let report = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(report.anchored, 3);

    let puts = s3.puts().await;
    assert_eq!(puts.len(), 3);
    let mut prev: Option<SignedAuditCheckpoint> = None;
    for (idx, p) in puts.iter().enumerate() {
        let id = u64::try_from(idx + 1).unwrap();
        assert!(p.key.ends_with(&format!("ckpt_{id:020}.json")));
        let ckpt: SignedAuditCheckpoint = serde_json::from_slice(&p.body).unwrap();
        verify_audit_checkpoint_transition(prev.as_ref(), &ckpt, &vk).unwrap();
        prev = Some(ckpt);
    }
}

#[tokio::test]
async fn t2_f16_01_empty_audit_log_checkpoint_trigger_no_ops_cleanly() {
    let clock = Arc::new(SubSecClock::new(1_770_060_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;

    let res = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap();
    assert!(res.is_none());
    let snap = srv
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
    assert!(snap.latest_checkpoint.is_none());
    assert_eq!(snap.checkpoints, Vec::new());
}

#[tokio::test]
async fn t2_f16_02_idle_audit_log_timer_tick_no_ops_without_duplicate_head_seq() {
    let clock = Arc::new(SubSecClock::new(1_770_065_000, 0));
    let srv = ServerFixture::spawn(
        HashMap::from([(
            "VEIL_AUDIT_CHECKPOINT_INTERVAL_SECS".to_owned(),
            "10".to_owned(),
        )]),
        Arc::clone(&clock),
    )
    .await;

    append_synthetic_events(&srv.audit, &clock, 2).await;
    let c1 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c1.checkpoint_id, 1);

    // Advance well beyond interval_secs with ZERO new audit events
    clock.advance_secs(120);
    let c2 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(false)
        .await
        .unwrap();
    assert!(c2.is_none());
}

#[tokio::test]
async fn t2_f16_03_grace_window_boundary_59s_60s_pass_and_61s_returns_503_unavailable() {
    let clock = Arc::new(SubSecClock::new(1_770_070_000, 0));
    let s3 = MockWormS3Server::start("veil-grace-worm").await;
    s3.set_mode(MockS3Mode::Unavailable503).await;

    let mut env = s3_env(&s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED".to_owned(),
        "true".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_GRACE_SECS".to_owned(),
        "60".to_owned(),
    );
    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;

    // Provision admin (triggers admin_bootstrap high-severity checkpoint 1 while within grace)
    let (admin, admin_dev) = provision_actor(&srv, "admin_grace", "AdminPass123!@#", true).await;
    let oldest = srv
        .audit
        .oldest_unanchored_checkpoint_captured_at()
        .await
        .unwrap()
        .expect("checkpoint 1 must exist and be unanchored");
    assert_eq!(oldest, truncate_to_micros(clock.now()));

    // At 59s: audit-protected mutation succeeds!
    clock.advance_secs(59);
    let (st_59, b_59) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_grace_59/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_59, StatusCode::CREATED, "59s must pass: {b_59}");

    // At 60s (boundary <= 60s): audit-protected mutation still succeeds!
    clock.advance_secs(1);
    let (st_60, b_60) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_grace_60/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_60, StatusCode::CREATED, "60s boundary must pass: {b_60}");

    // At 61s (> 60s): audit-protected mutations MUST fail closed with 503 AUDIT_ANCHORING_UNAVAILABLE!
    clock.advance_secs(1);
    let (st_61, b_61) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_grace_61/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(
        st_61,
        StatusCode::SERVICE_UNAVAILABLE,
        "61s must return 503: {b_61}"
    );
    assert_eq!(
        b_61["error"]["code"].as_str(),
        Some(AUDIT_ANCHORING_UNAVAILABLE_CODE)
    );

    // Read-only GET /v1/admin/audit-log/checkpoint MUST stay open even during 503 gate!
    let (get_st, get_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(
        get_st,
        StatusCode::OK,
        "GET /v1/admin/audit-log/checkpoint must remain open during outage: {get_body}"
    );
}

#[tokio::test]
async fn t2_f16_04_fail_open_accumulates_unanchored_checkpoints_over_600s_and_flushes_on_recovery()
{
    let clock = Arc::new(SubSecClock::new(1_770_080_000, 0));
    let s3 = MockWormS3Server::start("veil-failopen-worm").await;
    s3.set_mode(MockS3Mode::Unavailable503).await;

    let mut env = s3_env(&s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED".to_owned(),
        "false".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_GRACE_SECS".to_owned(),
        "60".to_owned(),
    );
    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;

    let (mut admin, admin_dev) =
        provision_actor(&srv, "admin_failopen", "AdminPass123!@#", true).await;
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    // Advance 650s while sink is down; refresh TOTP step-up and verify audit-protected mutations still succeed!
    clock.advance_secs(650);
    let fresh_code = totp_code_at(
        &admin.totp_secret,
        u64::try_from(srv.clock.now().timestamp()).unwrap(),
    );
    let (v_st, v_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/auth/totp/verify",
        Some(&admin),
        false,
        None,
        Some(json!({ "code": fresh_code })),
    )
    .await;
    assert_eq!(v_st, StatusCode::OK, "totp refresh failed: {v_body}");
    admin.step_up_token = v_body["step_up_token"].as_str().unwrap().to_owned();

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_failopen/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "fail-open must allow mutations: {body}"
    );
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        2
    );

    // Sink recovers -> both accumulated checkpoints flush cleanly!
    s3.set_mode(MockS3Mode::Normal).await;
    let report = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(report.anchored, 2);
    assert_eq!(
        srv.audit.list_unanchored_checkpoints(10).await.unwrap(),
        Vec::new()
    );
}

#[tokio::test]
async fn t2_f16_05_sub_microsecond_timestamp_truncated_before_hash_and_signature() {
    let clock = Arc::new(SubSecClock::new(1_770_090_000, 123_456_789));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;

    append_synthetic_events(&srv.audit, &clock, 1).await;
    let rec = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();

    // Exact microsecond truncation (789 sub-microsecond ns dropped!)
    assert_eq!(rec.captured_at.timestamp_subsec_nanos(), 123_456_000);
    let signed = rec.to_signed_audit_checkpoint();
    assert_eq!(
        signed.captured_at_micros,
        1_770_090_000 * 1_000_000 + 123_456
    );
    verify_audit_checkpoint(
        &signed,
        srv.state.audit_checkpoints.signer().verifying_key(),
    )
    .unwrap();
}

// ===========================================================================
// F17 — verify_audit_chain_segment & GET /v1/admin/audit-log/checkpoint
// ===========================================================================

#[tokio::test]
async fn t1_f17_01_verify_audit_chain_segment_full_chain_matches_verify_audit_chain() {
    let store = InMemoryAuditStore::new();
    let clock = SubSecClock::new(1_770_100_000, 0);
    append_synthetic_events(&store, &clock, 8).await;
    let entries = store.list_audit_entries(None).await.unwrap();
    assert_eq!(entries.len(), 8);

    verify_audit_chain(&entries).unwrap();
    verify_audit_chain_segment(&entries, 1, GENESIS_AUDIT_HASH).unwrap();
}

#[tokio::test]
async fn t1_f17_02_verify_audit_chain_segment_mid_chain_tail_segment() {
    let store = InMemoryAuditStore::new();
    let clock = SubSecClock::new(1_770_110_000, 0);
    append_synthetic_events(&store, &clock, 10).await;
    let entries = store.list_audit_entries(None).await.unwrap();

    // Verify arbitrary mid-chain tail segments starting at k + 1
    for k in [1usize, 4usize, 7usize, 9usize] {
        let prev_hash = entries[k - 1].entry_hash;
        verify_audit_chain_segment(&entries[k..], i64::try_from(k + 1).unwrap(), prev_hash)
            .expect("tail segment must verify cleanly");
    }
}

#[tokio::test]
async fn t1_f17_03_admin_get_audit_checkpoint_default_params_returns_full_snapshot() {
    let clock = Arc::new(SubSecClock::new(1_770_120_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;
    let (admin, admin_dev) = provision_actor(&srv, "admin_f17_03", "AdminPass123!@#", true).await;

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let snap: AuditCheckpointSnapshotResponse = serde_json::from_value(body).unwrap();
    assert_eq!(snap.signer_key_id, "s2-audit-ckpt-v1");
    assert!(snap.head_seq >= 1);
    assert!(snap.latest_checkpoint.is_some());
    assert_ne!(snap.checkpoints, Vec::new());
    assert_ne!(snap.chain_entries_segment, Vec::new());

    // Cryptographically verify returned checkpoint against returned verifying key
    let vk_bytes: [u8; 32] = BASE64_STANDARD
        .decode(&snap.checkpoint_verifying_key_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let vk = Ed25519VerifyingKey::try_from_bytes(vk_bytes).unwrap();
    let latest_signed = snap
        .latest_checkpoint
        .unwrap()
        .to_signed_audit_checkpoint()
        .unwrap();
    verify_audit_checkpoint(&latest_signed, &vk).unwrap();
    verify_audit_chain_segment(&snap.chain_entries_segment, 1, GENESIS_AUDIT_HASH).unwrap();
}

#[tokio::test]
async fn t1_f17_04_admin_get_audit_checkpoint_with_since_seq_and_anchor_params() {
    let clock = Arc::new(SubSecClock::new(1_770_130_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;
    let (admin, admin_dev) = provision_actor(&srv, "admin_f17_04", "AdminPass123!@#", true).await;

    // Capture checkpoint 1 (already created at bootstrap), then add events and capture 2 & 3
    let snap_init = srv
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
    let c1 = snap_init.latest_checkpoint.unwrap();

    clock.advance_secs(5);
    append_synthetic_events(&srv.audit, &clock, 3).await;
    let _c2 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();

    clock.advance_secs(5);
    append_synthetic_events(&srv.audit, &clock, 3).await;
    let _c3 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        &format!(
            "/v1/admin/audit-log/checkpoint?since_seq={}&anchor_checkpoint_id=1&since_checkpoint_id=1",
            c1.head_seq
        ),
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let snap: AuditCheckpointSnapshotResponse = serde_json::from_value(body).unwrap();
    let anchor = snap
        .anchor_checkpoint
        .as_ref()
        .expect("anchor_checkpoint=1");
    assert_eq!(anchor.checkpoint_id, 1);
    assert_eq!(
        snap.anchor_head_entry_hash_hex.as_deref(),
        Some(hex::encode(c1.head_entry_hash).as_str())
    );
    assert_eq!(snap.checkpoints.len(), 3);
    assert_eq!(snap.chain_entries_segment[0].seq, c1.head_seq + 1);
    verify_audit_chain_segment(
        &snap.chain_entries_segment,
        c1.head_seq + 1,
        c1.head_entry_hash,
    )
    .unwrap();
}

#[tokio::test]
async fn t2_f17_01_verify_audit_chain_segment_empty_gap_prev_hash_and_entry_hash_mismatch() {
    // 1. Empty slice -> Ok(())
    verify_audit_chain_segment(&[], 5, [0x11u8; 32]).unwrap();

    let store = InMemoryAuditStore::new();
    let clock = SubSecClock::new(1_770_140_000, 0);
    append_synthetic_events(&store, &clock, 6).await;
    let entries = store.list_audit_entries(None).await.unwrap();

    // 2. Sequence gap: expected_start_seq = 5, actual = 6
    let gap_err = verify_audit_chain_segment(&entries[5..], 5, entries[4].entry_hash).unwrap_err();
    assert!(matches!(
        gap_err,
        AuditChainViolation::SequenceGap {
            expected_seq: 5,
            actual_seq: 6
        }
    ));

    // 3. Wrong expected_prev_hash -> PrevHashMismatch
    let prev_err = verify_audit_chain_segment(&entries[2..], 3, [0xFFu8; 32]).unwrap_err();
    assert!(matches!(
        prev_err,
        AuditChainViolation::PrevHashMismatch { seq: 3 }
    ));

    // 4. Mutated field -> EntryHashMismatch
    let mut tampered: Vec<AuditLogEntry> = entries[2..].to_vec();
    tampered[1].reason_code = "FORGED".to_owned();
    let hash_err = verify_audit_chain_segment(&tampered, 3, entries[1].entry_hash).unwrap_err();
    assert!(matches!(
        hash_err,
        AuditChainViolation::EntryHashMismatch { seq: 4 }
    ));
}

#[tokio::test]
async fn t2_f17_02_audit_checkpoint_endpoint_authz_non_admin_no_stepup_no_dpop_rejected() {
    let clock = Arc::new(SubSecClock::new(1_770_150_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;
    let (admin, admin_dev) = provision_actor(&srv, "admin_authz", "AdminPass123!@#", true).await;
    let (user, user_dev) = provision_actor(&srv, "user_authz", "UserPass123!@#", false).await;

    // 1. Non-admin user -> 403 ADMIN_REQUIRED
    let (st_user, b_user) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&user),
        true,
        Some(&user_dev),
        None,
    )
    .await;
    assert_eq!(st_user, StatusCode::FORBIDDEN, "{b_user}");
    assert_eq!(
        b_user["error"]["code"].as_str(),
        Some("ADMIN_REQUIRED"),
        "{b_user}"
    );

    // 2. Admin without TOTP step-up -> 403 TOTP_STEP_UP_REQUIRED
    let (st_nostep, b_nostep) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        false,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st_nostep, StatusCode::FORBIDDEN, "{b_nostep}");
    assert_eq!(
        b_nostep["error"]["code"].as_str(),
        Some("TOTP_STEP_UP_REQUIRED"),
        "{b_nostep}"
    );

    // 3. Admin without DPoP -> 401 DPOP_PROOF_MISSING
    let (st_nodpop, b_nodpop) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&admin),
        true,
        None,
        None,
    )
    .await;
    assert_eq!(st_nodpop, StatusCode::UNAUTHORIZED, "{b_nodpop}");
    assert_eq!(
        b_nodpop["error"]["code"].as_str(),
        Some("DPOP_PROOF_MISSING"),
        "{b_nodpop}"
    );
}

#[tokio::test]
async fn t2_f17_03_audit_checkpoint_endpoint_invalid_query_params_400() {
    let clock = Arc::new(SubSecClock::new(1_770_160_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;
    let (admin, admin_dev) = provision_actor(&srv, "admin_qp", "AdminPass123!@#", true).await;

    for query in [
        "since_seq=-1",
        "anchor_checkpoint_id=0",
        "since_checkpoint_id=0",
    ] {
        let (st, body) = send_req(
            &srv.client,
            &srv.base_url,
            &srv.clock,
            Method::GET,
            &format!("/v1/admin/audit-log/checkpoint?{query}"),
            Some(&admin),
            true,
            Some(&admin_dev),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
}

#[tokio::test]
async fn t2_f17_04_audit_checkpoint_endpoint_since_seq_ge_head_and_unknown_anchor_id() {
    let clock = Arc::new(SubSecClock::new(1_770_170_000, 0));
    let srv = ServerFixture::spawn(HashMap::new(), Arc::clone(&clock)).await;
    let (admin, admin_dev) = provision_actor(&srv, "admin_edge", "AdminPass123!@#", true).await;

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint?since_seq=999999&anchor_checkpoint_id=9999",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let snap: AuditCheckpointSnapshotResponse = serde_json::from_value(body).unwrap();
    assert_eq!(snap.chain_entries_segment, Vec::new());
    assert!(snap.anchor_checkpoint.is_none());
    assert!(snap.head_seq >= 1);
    assert!(snap.latest_checkpoint.is_some());
}

#[tokio::test]
async fn t2_f17_05_audit_checkpoint_endpoint_fresh_server_zero_checkpoints_200() {
    // Seed an Admin directly in store without calling /v1/admin/bootstrap so 0 checkpoints exist
    let clock = Arc::new(SubSecClock::new(1_770_180_000, 0));
    let srv = ServerFixture::spawn(
        HashMap::from([(
            "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
            "99999".to_owned(),
        )]),
        Arc::clone(&clock),
    )
    .await;

    let password = "FreshAdminPass123!@#";
    let username = "fresh_zero_ckpt_admin";
    let pw_hash = hash_password_argon2id(password, Argon2Config::fast_for_tests()).unwrap();
    let now = srv.clock.now();
    srv.state
        .store
        .create_account(AccountRecord {
            user_id: UserId::new("usr_fresh_zero_admin").unwrap(),
            username: username.to_owned(),
            password_hash: pw_hash,
            role: AccountRole::Admin,
            status: AccountStatus::Active,
            credentials_version: 1,
            created_at: now,
            updated_at: now,
            status_changed_at: None,
        })
        .await
        .unwrap();

    // Login, enroll TOTP & device (none of these are high-severity -> 0 checkpoints!)
    let login_json: Value = srv
        .client
        .post(format!("{}/v1/auth/login", srv.base_url))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_id = login_json["user_id"].as_str().unwrap().to_owned();
    let access_token = login_json["access_token"].as_str().unwrap().to_owned();
    let enroll_json: Value = srv
        .client
        .post(format!("{}/v1/auth/totp/enroll", srv.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "current_password": password }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = enroll_json["secret_base32"].as_str().unwrap();
    let code = totp_code_at(secret, u64::try_from(srv.clock.now().timestamp()).unwrap());
    let confirm_json: Value = srv
        .client
        .post(format!("{}/v1/auth/totp/confirm", srv.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let actor = Actor {
        access_token,
        step_up_token: confirm_json["step_up_token"].as_str().unwrap().to_owned(),
        totp_secret: secret.to_owned(),
    };

    let dev_id = "dev_fresh_zero_admin";
    let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let dpk_bytes = *dsk.verifying_key().unwrap().as_bytes();
    let x25519_pk = *kem.public_key().x25519.as_bytes();
    let mlkem_pk = kem.public_key().ml_kem_768.as_bytes();
    let now_ts = srv.clock.now().timestamp();
    let nonce: [u8; 16] = *Uuid::new_v4().as_bytes();
    let self_pop = build_device_self_pop_transcript(
        &user_id,
        dev_id,
        DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
        &x25519_pk,
        mlkem_pk,
        &dpk_bytes,
        &sha256_digest(actor.access_token.as_bytes()),
        &sha256_digest(actor.step_up_token.as_bytes()),
        now_ts,
        &nonce,
    );
    let sig = dsk.sign(&self_pop).unwrap();
    let (est, ebody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/devices/enroll",
        Some(&actor),
        true,
        None,
        Some(json!({
            "device_id": dev_id,
            "algorithm": "x25519-mlkem768",
            "public_key_b64": BASE64_STANDARD.encode(x25519_pk),
            "public_key_mlkem768_b64": BASE64_STANDARD.encode(mlkem_pk),
            "public_key_ed25519_b64": BASE64_STANDARD.encode(dpk_bytes),
            "device_self_pop_ts_unix_secs": now_ts,
            "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
            "device_self_pop_sig_b64": BASE64_STANDARD.encode(sig.as_bytes()),
            "label": "zero-ckpt",
        })),
    )
    .await;
    assert_eq!(est, StatusCode::OK, "{ebody}");
    let dev = DeviceBundle {
        device_id: dev_id.to_owned(),
        dsk,
    };

    // Call real HTTP GET /v1/admin/audit-log/checkpoint with ZERO checkpoints captured
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&actor),
        true,
        Some(&dev),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let snap: AuditCheckpointSnapshotResponse = serde_json::from_value(body).unwrap();
    assert!(snap.latest_checkpoint.is_none());
    assert_eq!(snap.checkpoints, Vec::new());
    assert!(snap.head_seq >= 1);
    assert_ne!(snap.chain_entries_segment, Vec::new());
    verify_audit_chain_segment(&snap.chain_entries_segment, 1, GENESIS_AUDIT_HASH).unwrap();
}

// ===========================================================================
// Tier 3 & Tier 4 Scenarios in S2 (`T3-08`, `T3-09`, `T4-05`)
// ===========================================================================

#[tokio::test]
async fn t3_08_s3_worm_412_matching_hash_sig_recovery_vs_tampered_conflict() {
    let clock = Arc::new(SubSecClock::new(1_770_200_000, 0));
    let s3 = MockWormS3Server::start("veil-t3-08").await;

    // Part A: CrashAfterStoreOnce -> 412 -> GET -> constant-time hash+sig match -> idempotent anchor!
    s3.set_mode(MockS3Mode::CrashAfterStoreOnce { crashed: false })
        .await;
    let srv = ServerFixture::spawn(s3_env(&s3), Arc::clone(&clock)).await;
    append_synthetic_events(&srv.audit, &clock, 2).await;
    let c1 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();

    // First flush hits simulated 500 after S3 persisted exact bytes -> DB stays unanchored
    let r1 = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(r1.failures, 1);
    assert_eq!(r1.anchored, 0);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    // Retry flush hits 412 -> GET verifies hash+sig in constant time -> marks DB anchored!
    let r2 = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(r2.anchored, 1);
    assert_eq!(r2.conflicts, 0);
    assert!(s3.get_count().await >= 1);
    assert_eq!(
        srv.audit.list_unanchored_checkpoints(10).await.unwrap(),
        Vec::new()
    );

    // Part B: TamperedPreexisting412 (both tampered hash AND tampered signature) -> AUDIT_ANCHOR_CONFLICT & stays NULL!
    clock.advance_secs(5);
    append_synthetic_events(&srv.audit, &clock, 2).await;
    let c2 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c2.checkpoint_id, 2);

    // B1: Tampered checkpoint_hash on 412 GET
    let mut forged_hash_ckpt = c2.to_signed_audit_checkpoint();
    forged_hash_ckpt.checkpoint_hash[0] ^= 0x01;
    s3.set_mode(MockS3Mode::TamperedPreexisting412 {
        forged_body: serde_json::to_vec(&forged_hash_ckpt).unwrap(),
    })
    .await;
    let r_bad_hash = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(r_bad_hash.conflicts, 1);
    assert_eq!(r_bad_hash.anchored, 0);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1,
        "tampered hash on 412 MUST keep external_anchor_uri IS NULL"
    );

    // B2: Tampered signature (same checkpoint_hash!) on 412 GET
    let mut forged_sig_ckpt = c2.to_signed_audit_checkpoint();
    let mut sig_bytes = *forged_sig_ckpt.signature.as_bytes();
    sig_bytes[0] ^= 0x80;
    forged_sig_ckpt.signature = Ed25519Signature::from_bytes(sig_bytes);
    s3.set_mode(MockS3Mode::TamperedPreexisting412 {
        forged_body: serde_json::to_vec(&forged_sig_ckpt).unwrap(),
    })
    .await;
    let r_bad_sig = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(r_bad_sig.conflicts, 1);
    assert_eq!(r_bad_sig.anchored, 0);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1,
        "tampered signature on 412 MUST keep external_anchor_uri IS NULL"
    );
    let _ = c1;
}

#[tokio::test]
async fn t3_09_zero_external_io_inside_lock_deterministic_hold_until_released() {
    let clock = Arc::new(SubSecClock::new(1_770_210_000, 0));
    let s3 = MockWormS3Server::start("veil-t3-09").await;
    let put_started = Arc::new(Notify::new());
    let release_put = Arc::new(Notify::new());
    s3.set_mode(MockS3Mode::HoldUntilReleased {
        put_started: Arc::clone(&put_started),
        release_put: Arc::clone(&release_put),
    })
    .await;

    let srv = Arc::new(ServerFixture::spawn(s3_env(&s3), Arc::clone(&clock)).await);
    let (admin, admin_dev) = provision_actor(&srv, "admin_t3_09", "AdminPass123!@#", true).await;
    let admin = Arc::new(admin);
    let admin_dev = Arc::new(admin_dev);
    assert_eq!(
        srv.audit
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    // Spawn Phase B flush in background; wait until S3 PUT is deterministically blocked in flight
    let coord = srv.state.audit_checkpoints.clone();
    let flush_task = tokio::spawn(async move { coord.flush_unanchored_checkpoints_once().await });
    tokio::time::timeout(Duration::from_secs(5), put_started.notified())
        .await
        .expect("S3 PUT must start and block on release_put");

    // While S3 PUT is blocked indefinitely, fire 10 concurrent audit-emitting HTTP mutations
    let mut mutation_handles = Vec::new();
    for i in 0..10 {
        let srv_c = Arc::clone(&srv);
        let adm = Arc::clone(&admin);
        let dev = Arc::clone(&admin_dev);
        mutation_handles.push(tokio::spawn(async move {
            let (st, body) = send_req(
                &srv_c.client,
                &srv_c.base_url,
                &srv_c.clock,
                Method::POST,
                &format!("/v1/policies/ws_t3_09_{i}/rules"),
                Some(&adm),
                true,
                Some(&dev),
                Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{body}");
        }));
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        for h in mutation_handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("all 10 concurrent audit mutations MUST complete while S3 PUT is blocked");

    // Release the held S3 PUT and confirm Phase B finishes anchoring checkpoint 1 cleanly
    release_put.notify_one();
    let report = tokio::time::timeout(Duration::from_secs(5), flush_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(report.anchored >= 1);
}

#[tokio::test]
async fn t4_05_sink_outage_grace_window_503_crash_after_store_412_recovery_and_resume() {
    let clock = Arc::new(SubSecClock::new(1_770_220_000, 0));
    let s3 = MockWormS3Server::start("veil-t4-05").await;
    let mut env = s3_env(&s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED".to_owned(),
        "true".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_GRACE_SECS".to_owned(),
        "60".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
        "3".to_owned(),
    );

    let srv = ServerFixture::spawn(env, Arc::clone(&clock)).await;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = spawn_audit_checkpoint_worker(srv.state.audit_checkpoints.clone(), shutdown_rx);

    // 1. Healthy sink: provision admin (triggers checkpoint 1) and anchor cleanly
    let (admin, admin_dev) = provision_actor(&srv, "admin_t4_05", "AdminPass123!@#", true).await;
    let _ = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(
        srv.audit.list_unanchored_checkpoints(10).await.unwrap(),
        Vec::new()
    );

    // 2. Switch S3 to Unavailable503; trigger checkpoint 2 via audit-protected policy mutation
    s3.set_mode(MockS3Mode::Unavailable503).await;
    clock.advance_secs(5);
    let (st_p2, b_p2) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_t4_05_p2/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_p2, StatusCode::CREATED, "{b_p2}");
    assert_ne!(
        srv.audit.list_unanchored_checkpoints(10).await.unwrap(),
        Vec::new()
    );

    // 3. Within <= 60s grace window, audit-protected mutations succeed
    clock.advance_secs(40);
    let (st_ok, b_ok) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_t4_05_grace/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::CREATED, "{b_ok}");

    // 4. Advance past 60s -> 503 AUDIT_ANCHORING_UNAVAILABLE
    clock.advance_secs(25);
    let (st_503, b_503) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_t4_05_blocked/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_503, StatusCode::SERVICE_UNAVAILABLE, "{b_503}");
    assert_eq!(
        b_503["error"]["code"].as_str(),
        Some(AUDIT_ANCHORING_UNAVAILABLE_CODE)
    );

    // 5. Shut down background worker cleanly BEFORE switching to CrashAfterStoreOnce so it cannot
    //    race and steal the single crash fault or pre-drain the deterministic 412 recovery flush.
    let _ = shutdown_tx.send(true);
    let _ = worker.await;

    s3.set_mode(MockS3Mode::CrashAfterStoreOnce { crashed: false })
        .await;
    let r_crash = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert!(r_crash.failures >= 1);

    let r_rec = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert!(r_rec.anchored >= 1);
    assert_eq!(
        srv.audit.list_unanchored_checkpoints(10).await.unwrap(),
        Vec::new()
    );

    // 6. Audit-protected mutations immediately resume (201) and GET /v1/admin/audit-log/checkpoint verifies against S3!
    let (st_resume, b_resume) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_t4_05_resumed/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_resume, StatusCode::CREATED, "{b_resume}");

    let s3_anchor = s3
        .get_stored_checkpoint(1)
        .await
        .expect("checkpoint 1 in S3");
    let (st_snap, b_snap) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        &format!(
            "/v1/admin/audit-log/checkpoint?since_seq={}&anchor_checkpoint_id=1&since_checkpoint_id=1",
            s3_anchor.head_seq
        ),
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st_snap, StatusCode::OK, "{b_snap}");
    let snap: AuditCheckpointSnapshotResponse = serde_json::from_value(b_snap).unwrap();
    verify_audit_checkpoint_snapshot_against_anchor(
        &snap,
        srv.state.audit_checkpoints.signer().verifying_key(),
        Some(&s3_anchor),
    )
    .expect("recovered snapshot must verify cleanly against external S3 WORM anchor");
}
