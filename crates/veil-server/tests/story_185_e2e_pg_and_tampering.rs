//! Opaque-box 4-tier E2E test suite for GitHub Issue #185 (ADR-005 Story 4) — Suite `S3`:
//! - Default CI (non-ignored):
//!   - `T1-F03-01`: Static SQL inspection of Migration `0013_blob_commitments_and_audit_checkpoints.sql`
//!     (zero `DO $$` blocks, clean `;`-split standalone DDL, exact column/constraint/index names)
//! - Live PostgreSQL 16 (`#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]`):
//!   - `T1-F03-02..05`: Isolated schema migration `0001..=0013`, 3x idempotent re-run, catalog verification
//!   - `T2-F03-01..05`: DB-level constraint probes asserting exact SQLSTATE `23514`, `23503`, `23505`
//!   - `T1-F17-05`: `REPEATABLE READ READ ONLY` `GET /v1/admin/audit-log/checkpoint` snapshot consistency
//!   - `T3-08`: Live-PG S3 WORM `412` matching-hash recovery vs tampered `AUDIT_ANCHOR_CONFLICT`
//!   - `T3-09`: Live-PG `AUDIT_LOG_ADVISORY_LOCK_KEY` non-blocking proof (`HoldUntilReleased`)
//!   - `T4-05`: Live-PG sink outage, grace-window `503 AUDIT_ANCHORING_UNAVAILABLE`, and `412` recovery
//!   - `T1-F04-05` & `T3-11`: Dual-backend Live-PG vs `InMemory` semantic parity matrix
//!   - `T4-02`: Compromised DB-writer rollback attacks (tail truncation, full table rewrite, mid-chain tamper)
//!   - `T4-03`: High-concurrency L1–L5 lock-hierarchy stress (`connect_isolated_pg_schema(32)`, 20+ rounds, 0 `40P01` deadlocks, 0 HTTP `500`s).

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

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, StatusCode as AxumStatusCode};
use axum::response::IntoResponse;
use axum::routing::put;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone as _, Utc};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor as _, PgPool, Row};
use tokio::net::TcpListener;
use tokio::sync::{Barrier, Mutex, Notify};
use tokio::task::JoinHandle;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_core::crypto::{
    CipherSuite, DeviceRosterEntry, DeviceRosterStatement, Ed25519Signature, Ed25519SigningKey,
    Ed25519VerifyingKey, EnvelopeScope, HybridClientKeyPair, KeyWrapAlgorithm, MemoryLockPolicy,
    RosterDeviceStatus, RosterKemAlgorithm, SecretBuffer, SignedAuditCheckpoint,
    UnsignedBlobFreshnessCommitment, UnsignedDeviceRosterStatement, UnsignedWkekEpochCommitment,
    UnsignedWorkspaceAuthorityStatement, WkekEpochCommitment, WkekRecipientDevice, WkekWrapPosture,
    WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceAuthorityStatement, WrapOptions,
    compute_recipient_devices_hash, compute_wkek_key_commitment, hash_device_roster_statement,
    hash_wkek_epoch_commitment, hash_workspace_authority_statement, sha256_digest,
    sign_blob_freshness_commitment, sign_device_roster_statement, sign_wkek_epoch_commitment,
    sign_workspace_authority_statement, wrap_key_hybrid_with_options,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768, build_device_self_pop_transcript,
    build_http_dpop_transcript, canonicalize_dpop_path_and_query,
};
use veil_core::{UserId, WORKSPACE_MANIFEST_RESOURCE_ID};
use veil_server::{
    AUDIT_ANCHORING_UNAVAILABLE_CODE, AUDIT_ROLLBACK_DETECTED_CODE, AppState, Argon2Config,
    AuditChainViolation, AuditCheckpointSnapshotResponse, AuditStore as _, BOOTSTRAP_TOKEN_HEADER,
    Clock, DEVICE_ID_HEADER, DPOP_HEADER, ExchangeSessionManager, GENESIS_AUDIT_HASH,
    InMemoryAuditStore, InMemoryDpopNonceStore, InMemoryIdentityStore, NewAuditEvent,
    PostgresAuditStore, PostgresIdentityStore, STEP_UP_HEADER, ServerConfig, build_router,
    truncate_to_micros, verify_audit_chain, verify_audit_chain_segment,
    verify_audit_checkpoint_snapshot_against_anchor,
};

const MIGRATION_0013_SQL: &str =
    include_str!("../migrations/0013_blob_commitments_and_audit_checkpoints.sql");
const BOOTSTRAP_SECRET: &str = "s3_story185_pg_bootstrap_secret_0123456789abcdef";

// ===========================================================================
// Default CI (Non-Ignored): T1-F03-01 Static Migration 0013 SQL Inspection
// ===========================================================================

#[test]
fn t1_f03_01_static_migration_0013_sql_inspection_zero_do_blocks_exact_ddl() {
    // 1. Zero DO $$ or PL/pgSQL dollar-quoted blocks
    assert!(
        !MIGRATION_0013_SQL.contains("$$"),
        "Migration 0013 MUST contain zero DO $$ / dollar-quoted blocks"
    );
    assert!(
        !MIGRATION_0013_SQL.to_ascii_uppercase().contains("DO $"),
        "Migration 0013 MUST NOT contain DO blocks"
    );

    // 2. Clean semicolon-split standalone DDL statements
    let statements: Vec<String> = MIGRATION_0013_SQL
        .split(';')
        .map(|s| {
            s.lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n")
                .trim()
                .to_owned()
        })
        .filter(|s| !s.is_empty())
        .collect();
    assert!(
        statements.len() >= 25,
        "expected >= 25 standalone DDL statements, found {}",
        statements.len()
    );
    for stmt in &statements {
        let upper = stmt.to_ascii_uppercase();
        assert!(
            upper.starts_with("ALTER TABLE")
                || upper.starts_with("CREATE TABLE")
                || upper.starts_with("CREATE INDEX"),
            "unexpected statement prefix in Migration 0013: {stmt}"
        );
    }

    // 3. Exact required columns, constraints, tables, and indexes from ADR-005 §4.1
    for needle in [
        "current_blob_sha256",
        "prev_blob_sha256",
        "current_revision",
        "commitment_authority_seq",
        "commitment_signer_user_id",
        "commitment_signer_root_generation",
        "commitment_signer_roster_seq",
        "commitment_signer_device_id",
        "commitment_signature_algorithm",
        "commitment_signature",
        "commitment_pq_signature",
        "fk_opaque_resources_commitment_authority",
        "REFERENCES workspace_authority_statements (workspace_id, authority_seq) ON DELETE RESTRICT",
        "chk_opaque_resources_commitment_consistency",
        "chk_opaque_resources_blob_sha256_len",
        "chk_opaque_resources_prev_blob_sha256_len",
        "chk_opaque_resources_revision_pos",
        "chk_opaque_resources_commitment_authority_seq_pos",
        "chk_opaque_resources_commitment_root_gen_pos",
        "chk_opaque_resources_commitment_roster_seq_pos",
        "chk_opaque_resources_commitment_sig_alg",
        "chk_opaque_resources_commitment_sig_len",
        "chk_opaque_resources_commitment_pq_sig_len",
        "CREATE TABLE IF NOT EXISTS audit_log_checkpoints",
        "REFERENCES audit_log (seq) ON DELETE RESTRICT",
        "idx_audit_log_checkpoints_head_seq",
        "idx_audit_log_checkpoints_unanchored",
        "WHERE external_anchor_uri IS NULL",
    ] {
        assert!(
            MIGRATION_0013_SQL.contains(needle),
            "Migration 0013 missing expected DDL token `{needle}`"
        );
    }
}

// ===========================================================================
// Shared Live-PG Helpers & Isolated Per-Test Schema
// ===========================================================================

fn assert_pg_sqlstate(err: &sqlx::Error, expected_code: &str, context: &str) {
    match err {
        sqlx::Error::Database(db_err) => {
            assert_eq!(
                db_err.code().as_deref(),
                Some(expected_code),
                "wrong PostgreSQL SQLSTATE in {context}: got {:?} ({})",
                db_err.code(),
                db_err.message()
            );
        }
        other => {
            panic!("expected sqlx::Error::Database({expected_code}) in {context}, got {other:?}")
        }
    }
}

fn assert_no_http_deadlock(status: StatusCode, body: &Value, context: &str) {
    let serialized = body.to_string();
    assert_ne!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "HTTP 500 in {context}: {serialized}"
    );
    assert!(
        !serialized.contains("40P01") && !serialized.to_ascii_lowercase().contains("deadlock"),
        "PostgreSQL 40P01 deadlock in {context}: {serialized}"
    );
}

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

        let schema_name = format!("veil_t185_{}", Uuid::new_v4().simple());
        sqlx::query(&format!(r#"CREATE SCHEMA "{schema_name}""#))
            .execute(&base_pool)
            .await
            .expect("create isolated schema");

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
            .expect("apply embedded migrations 0001..=0013");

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

// ---------------------------------------------------------------------------
// MockWormS3Server for Live-PG Audit Checkpoint Tests
// ---------------------------------------------------------------------------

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
    let hold_handles = {
        let guard = state.lock().await;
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
            [("etag", "\"held-etag\"")],
            String::new(),
        );
    }

    let mut guard = state.lock().await;
    match &mut guard.mode {
        MockS3Mode::Unavailable503 => (
            AxumStatusCode::SERVICE_UNAVAILABLE,
            [("etag", "")],
            "unavailable".to_owned(),
        ),
        MockS3Mode::TamperedPreexisting412 { .. } => (
            AxumStatusCode::PRECONDITION_FAILED,
            [("etag", "\"tampered\"")],
            "precondition failed".to_owned(),
        ),
        MockS3Mode::CrashAfterStoreOnce { crashed } => {
            if !*crashed {
                *crashed = true;
                guard.objects.insert(key, body.to_vec());
                (
                    AxumStatusCode::INTERNAL_SERVER_ERROR,
                    [("etag", "")],
                    "crash after store".to_owned(),
                )
            } else if guard.objects.contains_key(&key)
                && header_str(&headers, "if-none-match").as_deref() == Some("*")
            {
                (
                    AxumStatusCode::PRECONDITION_FAILED,
                    [("etag", "\"recovered\"")],
                    "exists".to_owned(),
                )
            } else {
                guard.objects.insert(key, body.to_vec());
                (AxumStatusCode::OK, [("etag", "\"ok\"")], String::new())
            }
        }
        MockS3Mode::Normal | MockS3Mode::HoldUntilReleased { .. } => {
            if guard.objects.contains_key(&key)
                && header_str(&headers, "if-none-match").as_deref() == Some("*")
            {
                (
                    AxumStatusCode::PRECONDITION_FAILED,
                    [("etag", "\"exists\"")],
                    "exists".to_owned(),
                )
            } else {
                guard.objects.insert(key, body.to_vec());
                (AxumStatusCode::OK, [("etag", "\"ok\"")], String::new())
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
            [("etag", "\"tampered\"")],
            forged_body.clone(),
        );
    }
    if let Some(bytes) = guard.objects.get(&key) {
        (AxumStatusCode::OK, [("etag", "\"ok\"")], bytes.clone())
    } else {
        (AxumStatusCode::NOT_FOUND, [("etag", "")], Vec::new())
    }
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
            "AKIAVEILPG16TEST01".to_owned(),
        ),
        (
            "VEIL_AUDIT_CHECKPOINT_S3_SECRET_ACCESS_KEY".to_owned(),
            "pg16-worm-secret-key-0123456789".to_owned(),
        ),
    ])
}

fn make_config(extra: HashMap<String, String>) -> ServerConfig {
    let mut env: HashMap<String, String> = HashMap::from([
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
            "pg16-audit-ckpt-v1".to_owned(),
        ),
        (
            "VEIL_ADMIN_BOOTSTRAP_TOKEN".to_owned(),
            BOOTSTRAP_SECRET.to_owned(),
        ),
        ("VEIL_REQUIRE_DEVICE_POP".to_owned(), "false".to_owned()),
    ]);
    env.extend(extra);
    let mut cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
    cfg.argon2 = Argon2Config::fast_for_tests();
    cfg.auth_rate_limit_max_requests = 10_000;
    cfg
}

struct LiveServer {
    base_url: String,
    client: Client,
    clock: Arc<SubSecClock>,
    state: AppState,
    handle: JoinHandle<()>,
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl LiveServer {
    async fn spawn_pg(
        pool: PgPool,
        extra_env: HashMap<String, String>,
        clock: Arc<SubSecClock>,
    ) -> Self {
        let cfg = Arc::new(make_config(extra_env));
        let pg_identity = Arc::new(PostgresIdentityStore::new(pool));
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let state = AppState::with_postgres(cfg, pg_identity, clock_dyn).unwrap();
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
            handle,
        }
    }

    async fn spawn_inmemory(extra_env: HashMap<String, String>, clock: Arc<SubSecClock>) -> Self {
        let cfg = Arc::new(make_config(extra_env));
        let (identity, policy, key_vault) = InMemoryIdentityStore::new_linked_triple(64);
        let audit = Arc::new(InMemoryAuditStore::new());
        let exchange = Arc::new(ExchangeSessionManager::new());
        let dpop = Arc::new(InMemoryDpopNonceStore::new());
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let state = AppState::with_all_stores_and_dpop(
            cfg,
            Arc::new(identity),
            Arc::new(policy),
            Arc::new(key_vault),
            audit,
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
            handle,
        }
    }
}

struct Actor {
    user_id: String,
    username: String,
    password: String,
    totp_secret: String,
    access_token: String,
    step_up_token: String,
    rsk: Ed25519SigningKey,
}

struct DeviceBundle {
    device_id: String,
    user_id: String,
    kem: HybridClientKeyPair,
    dsk: Ed25519SigningKey,
    enrolled_at: i64,
}

impl DeviceBundle {
    fn to_roster_entry(&self) -> DeviceRosterEntry {
        DeviceRosterEntry {
            device_id: self.device_id.clone(),
            status: RosterDeviceStatus::Active,
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *self.kem.public_key().x25519.as_bytes(),
            public_key_mlkem: self.kem.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: *self.dsk.verifying_key().unwrap().as_bytes(),
            enrolled_at: self.enrolled_at,
            revoked_at: None,
        }
    }

    fn to_revoked_roster_entry(&self, revoked_at: i64) -> DeviceRosterEntry {
        DeviceRosterEntry {
            device_id: self.device_id.clone(),
            status: RosterDeviceStatus::Revoked,
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *self.kem.public_key().x25519.as_bytes(),
            public_key_mlkem: self.kem.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: *self.dsk.verifying_key().unwrap().as_bytes(),
            enrolled_at: self.enrolled_at,
            revoked_at: Some(revoked_at),
        }
    }

    fn to_wkek_recipient(&self) -> WkekRecipientDevice {
        WkekRecipientDevice {
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *self.kem.public_key().x25519.as_bytes(),
            public_key_mlkem768: self.kem.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: self.dsk.verifying_key().unwrap(),
        }
    }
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
    srv: &LiveServer,
    username: &str,
    password: &str,
    is_admin: bool,
) -> Actor {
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

    Actor {
        user_id,
        username: username.to_owned(),
        password: password.to_owned(),
        totp_secret: secret,
        access_token,
        step_up_token,
        rsk: Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap(),
    }
}

async fn login_additional_session(srv: &LiveServer, actor: &Actor) -> Actor {
    srv.clock.advance_secs(35);
    let login_resp = srv
        .client
        .post(format!("{}/v1/auth/login", srv.base_url))
        .json(&json!({ "username": actor.username, "password": actor.password }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json: Value = login_resp.json().await.unwrap();
    let access_token = login_json["access_token"].as_str().unwrap().to_owned();
    let code = totp_code_at(
        &actor.totp_secret,
        u64::try_from(srv.clock.now().timestamp()).unwrap(),
    );
    let verify_resp = srv
        .client
        .post(format!("{}/v1/auth/totp/verify", srv.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), StatusCode::OK);
    let verify_json: Value = verify_resp.json().await.unwrap();
    let step_up_token = verify_json["step_up_token"].as_str().unwrap().to_owned();
    Actor {
        user_id: actor.user_id.clone(),
        username: actor.username.clone(),
        password: actor.password.clone(),
        totp_secret: actor.totp_secret.clone(),
        access_token,
        step_up_token,
        rsk: Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap(),
    }
}

async fn enroll_device(srv: &LiveServer, actor: &Actor, device_id: &str) -> DeviceBundle {
    let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let dpk_bytes = *dsk.verifying_key().unwrap().as_bytes();
    let x25519_pk = *kem.public_key().x25519.as_bytes();
    let mlkem_pk = kem.public_key().ml_kem_768.as_bytes();
    let now_ts = srv.clock.now().timestamp();
    let nonce: [u8; 16] = *Uuid::new_v4().as_bytes();
    let self_pop = build_device_self_pop_transcript(
        &actor.user_id,
        device_id,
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

    let (status, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/devices/enroll",
        Some(actor),
        true,
        None,
        Some(json!({
            "device_id": device_id,
            "algorithm": "x25519-mlkem768",
            "public_key_b64": BASE64_STANDARD.encode(x25519_pk),
            "public_key_mlkem768_b64": BASE64_STANDARD.encode(mlkem_pk),
            "public_key_ed25519_b64": BASE64_STANDARD.encode(dpk_bytes),
            "device_self_pop_ts_unix_secs": now_ts,
            "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
            "device_self_pop_sig_b64": BASE64_STANDARD.encode(sig.as_bytes()),
            "label": device_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "enroll failed: {body}");
    let enrolled_at_dt: DateTime<Utc> = body["enrolled_at"].as_str().unwrap().parse().unwrap();
    DeviceBundle {
        device_id: device_id.to_owned(),
        user_id: actor.user_id.clone(),
        kem,
        dsk,
        enrolled_at: enrolled_at_dt.timestamp(),
    }
}

fn roster_to_json(stmt: &DeviceRosterStatement) -> Value {
    let entries: Vec<Value> = stmt
        .entries
        .iter()
        .map(|e| {
            let mut obj = json!({
                "device_id": e.device_id,
                "status": e.status.as_str(),
                "kem_algorithm": e.kem_algorithm.as_str(),
                "public_key_x25519_b64": BASE64_STANDARD.encode(e.public_key_x25519),
                "device_signing_pk_b64": BASE64_STANDARD.encode(e.device_signing_pk),
                "enrolled_at": e.enrolled_at,
            });
            if !e.public_key_mlkem.is_empty() {
                obj.as_object_mut().unwrap().insert(
                    "public_key_mlkem768_b64".to_owned(),
                    Value::String(BASE64_STANDARD.encode(&e.public_key_mlkem)),
                );
            }
            if let Some(rev) = e.revoked_at {
                obj.as_object_mut()
                    .unwrap()
                    .insert("revoked_at".to_owned(), json!(rev));
            }
            obj
        })
        .collect();
    json!({
        "format_version": stmt.format_version,
        "signature_algorithm": stmt.signature_algorithm.as_str(),
        "user_id": stmt.user_id,
        "root_generation": stmt.root_generation,
        "roster_seq": stmt.roster_seq,
        "prev_hash_hex": hex::encode(stmt.prev_hash),
        "root_pk_b64": BASE64_STANDARD.encode(&stmt.root_pk),
        "issued_at": stmt.issued_at,
        "entries": entries,
        "signature_b64": BASE64_STANDARD.encode(stmt.signature.as_bytes()),
    })
}

async fn register_root_and_genesis_roster(
    srv: &LiveServer,
    actor: &Actor,
    device: &DeviceBundle,
) -> [u8; 32] {
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: actor.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: srv.clock.now().timestamp(),
            entries: vec![device.to_roster_entry()],
        },
        &actor.rsk,
    )
    .unwrap();
    let hash = hash_device_roster_statement(&stmt).unwrap();
    let (status, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/identity/root",
        Some(actor),
        true,
        Some(device),
        Some(json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(actor.rsk.verifying_key().unwrap().as_bytes()),
            "genesis_statement": roster_to_json(&stmt),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register root failed: {body}");
    hash
}

fn authority_to_json(stmt: &WorkspaceAuthorityStatement) -> Value {
    let members: Vec<Value> = stmt
        .members
        .iter()
        .map(|m| {
            json!({
                "user_id": m.user_id,
                "role": m.role.as_str(),
                "member_root_pk_b64": BASE64_STANDARD.encode(&m.member_root_pk),
            })
        })
        .collect();
    json!({
        "format_version": stmt.format_version,
        "signature_algorithm": stmt.signature_algorithm.as_str(),
        "workspace_id": stmt.workspace_id,
        "authority_seq": stmt.authority_seq,
        "genesis_wk_version": stmt.genesis_wk_version,
        "prev_hash_hex": hex::encode(stmt.prev_hash),
        "signer_user_id": stmt.signer_user_id,
        "signer_root_pk_b64": BASE64_STANDARD.encode(&stmt.signer_root_pk),
        "issued_at": stmt.issued_at,
        "members": members,
        "signature_b64": BASE64_STANDARD.encode(stmt.signature.as_bytes()),
    })
}

#[allow(clippy::too_many_arguments)]
async fn publish_authority(
    srv: &LiveServer,
    signer: &Actor,
    signer_dev: &DeviceBundle,
    ws_id: &str,
    authority_seq: u64,
    genesis_wk_version: u32,
    prev_hash: [u8; 32],
    members: Vec<(&Actor, WorkspaceAuthorityRole)>,
) -> [u8; 32] {
    let mut member_list: Vec<WorkspaceAuthorityMember> = members
        .into_iter()
        .map(|(a, role)| WorkspaceAuthorityMember {
            user_id: a.user_id.clone(),
            role,
            member_root_pk: a.rsk.verifying_key().unwrap().as_bytes().to_vec(),
        })
        .collect();
    member_list.sort_by(|a, b| a.user_id.cmp(&b.user_id));

    let stmt = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_id.to_owned(),
            authority_seq,
            genesis_wk_version,
            prev_hash,
            signer_user_id: signer.user_id.clone(),
            issued_at: srv.clock.now().timestamp(),
            members: member_list,
        },
        &signer.rsk,
    )
    .unwrap();
    let stmt_hash = hash_workspace_authority_statement(&stmt).unwrap();
    let (status, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/authority"),
        Some(signer),
        true,
        Some(signer_dev),
        Some(authority_to_json(&stmt)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "publish authority: {body}");
    stmt_hash
}

fn wrap_envelope_json(
    ws_id: &str,
    res_id: &str,
    key_version: u32,
    device: &DeviceBundle,
    raw_key: &[u8; 32],
) -> Value {
    let aad = format!("{ws_id}:{res_id}:v{key_version}");
    let key_buf = SecretBuffer::with_policy(raw_key, MemoryLockPolicy::NoLock).unwrap();
    let wrapped = wrap_key_hybrid_with_options(
        &key_buf,
        device.kem.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version,
            aad: aad.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (ct, tag) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    json!({
        "recipient_user_id": device.user_id,
        "recipient_device_id": device.device_id,
        "key_version": key_version,
        "wrap_algorithm": wrapped.algorithm.as_str(),
        "payload_cipher_suite": CipherSuite::Aes256Gcm.as_str(),
        "ephemeral_public_key_b64": BASE64_STANDARD.encode(wrapped.ephemeral_public_key),
        "kem_ciphertext_b64": BASE64_STANDARD.encode(wrapped.kem_ciphertext.as_ref().unwrap()),
        "nonce_b64": BASE64_STANDARD.encode(wrapped.nonce),
        "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
        "integrity_tag_b64": BASE64_STANDARD.encode(tag),
        "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
    })
}

fn wkek_commitment_to_json(c: &WkekEpochCommitment) -> Value {
    let mut obj = json!({
        "format_version": c.format_version,
        "signature_algorithm": c.signature_algorithm.as_str(),
        "workspace_id": c.workspace_id,
        "wk_version": c.wk_version,
        "prev_commitment_hash_hex": hex::encode(c.prev_commitment_hash),
        "authority_seq": c.authority_seq,
        "authority_statement_hash_hex": hex::encode(c.authority_statement_hash),
        "wrap_posture": c.wrap_posture.as_str(),
        "payload_cipher_suite": c.payload_cipher_suite.as_str(),
        "recipient_devices_hash_hex": hex::encode(c.recipient_devices_hash),
        "wkek_key_commitment_hex": hex::encode(c.wkek_key_commitment),
        "issued_at": c.issued_at,
        "signer_user_id": c.signer_user_id,
        "signer_root_generation": c.signer_root_generation,
        "signer_roster_seq": c.signer_roster_seq,
        "signature_b64": BASE64_STANDARD.encode(c.signature.as_bytes()),
    });
    if let Some(ref dev_id) = c.signer_device_id {
        obj.as_object_mut()
            .unwrap()
            .insert("signer_device_id".to_owned(), Value::String(dev_id.clone()));
    }
    obj
}

#[allow(clippy::too_many_arguments)]
fn build_wkek_commitment_json(
    ws_id: &str,
    wk_version: u32,
    prev_commitment_hash: [u8; 32],
    authority_seq: u64,
    authority_hash: [u8; 32],
    wkek_bytes: &[u8; 32],
    recipients: &[&DeviceBundle],
    signer: &Actor,
    signer_dev: &DeviceBundle,
    now_ts: i64,
) -> (Value, [u8; 32]) {
    let wkek_buf = SecretBuffer::with_policy(wkek_bytes, MemoryLockPolicy::NoLock).unwrap();
    let mut recs: Vec<WkekRecipientDevice> =
        recipients.iter().map(|d| d.to_wkek_recipient()).collect();
    recs.sort_by(|a, b| {
        a.user_id
            .as_bytes()
            .cmp(b.user_id.as_bytes())
            .then_with(|| a.device_id.as_bytes().cmp(b.device_id.as_bytes()))
    });
    let recipient_devices_hash = compute_recipient_devices_hash(&recs).unwrap();
    let wkek_key_commitment = compute_wkek_key_commitment(
        &wkek_buf,
        ws_id,
        wk_version,
        &prev_commitment_hash,
        authority_seq,
        &authority_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &recipient_devices_hash,
    )
    .unwrap();
    let c = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: ws_id.to_owned(),
            wk_version,
            prev_commitment_hash,
            authority_seq,
            authority_statement_hash: authority_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash,
            wkek_key_commitment,
            issued_at: now_ts,
            signer_user_id: signer.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some(signer_dev.device_id.clone()),
        },
        &signer_dev.dsk,
    )
    .unwrap();
    let hash = hash_wkek_epoch_commitment(&c).unwrap();
    (wkek_commitment_to_json(&c), hash)
}

#[allow(clippy::too_many_arguments)]
fn sign_blob_commitment_b64(
    ws_id: &str,
    res_id: &str,
    key_version: u32,
    revision: u64,
    blob_id: &str,
    blob_sha256: [u8; 32],
    prev_blob_sha256: [u8; 32],
    authority_seq: u64,
    signer: &Actor,
    signer_dev: &DeviceBundle,
) -> String {
    let signed = sign_blob_freshness_commitment(
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.to_owned(),
            key_version,
            revision,
            blob_id: blob_id.to_owned(),
            blob_sha256,
            prev_blob_sha256,
            authority_seq,
            signer_user_id: signer.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: signer_dev.device_id.clone(),
        },
        &signer_dev.dsk,
    )
    .unwrap();
    BASE64_STANDARD.encode(signed.signature.as_bytes())
}

fn team_pool_dek_json(wk_version: u32, key_version: u32) -> Value {
    json!({
        "wk_version": wk_version,
        "key_version": key_version,
        "wrap_algorithm": "aes-256-gcm",
        "payload_cipher_suite": "aes-256-gcm",
        "nonce_b64": BASE64_STANDARD.encode([0x11u8; 12]),
        "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode([0x22u8; 32]),
        "integrity_tag_b64": BASE64_STANDARD.encode([0x33u8; 16]),
        "aad_context_b64": BASE64_STANDARD.encode(b"aad-team-pool"),
    })
}

async fn retrieve_envelopes_post(
    srv: &LiveServer,
    actor: &Actor,
    device: &DeviceBundle,
    ws_id: &str,
    res_id: &str,
) -> (StatusCode, Value) {
    let (s_st, s_b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/exchange/session",
        Some(actor),
        true,
        Some(device),
        Some(json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": device.device_id,
        })),
    )
    .await;
    assert_eq!(s_st, StatusCode::CREATED, "{s_b}");
    send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/envelopes/retrieve",
        Some(actor),
        true,
        Some(device),
        Some(json!({
            "workspace_id": ws_id,
            "resource_id": res_id,
            "device_id": device.device_id,
            "exchange_session_id": s_b["exchange_session_id"].as_str().unwrap(),
            "retrieval_nonce": s_b["retrieval_nonce"].as_str().unwrap(),
        })),
    )
    .await
}

// ===========================================================================
// Live-PG F3 Tier 1: Migration 0013 Application, Idempotency & Catalog Checks
// ===========================================================================

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f03_02_live_pg_migration_0001_to_0013_fresh_isolated_schema() {
    let iso = IsolatedPgSchema::create(4).await;

    let rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT version, name FROM _veil_schema_migrations ORDER BY version ASC")
            .fetch_all(&iso.pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 13, "expected 13 embedded migrations applied");
    assert_eq!(rows[12].0, 13);
    assert!(
        rows[12].1.contains("0013"),
        "migration 13 name mismatch: {}",
        rows[12].1
    );

    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f03_03_live_pg_migration_0013_three_times_idempotent_rerun() {
    let iso = IsolatedPgSchema::create(4).await;
    let pg_id = PostgresIdentityStore::new(iso.pool.clone());

    // Re-run migrate() 3x sequentially
    for _ in 0..3 {
        pg_id
            .migrate()
            .await
            .expect("migrate() must be idempotent on repeated calls");
    }

    // Also re-execute every raw DDL statement of Migration 0013 inside a single transaction
    let mut tx = iso.pool.begin().await.unwrap();
    for raw_stmt in MIGRATION_0013_SQL.split(';') {
        let cleaned: String = raw_stmt
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        sqlx::query(trimmed)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("statement failed idempotency re-run: {trimmed}\nerr: {e}"));
    }
    tx.commit().await.unwrap();

    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f03_04_live_pg_catalog_opaque_resources_11_columns_fks_and_checks() {
    let iso = IsolatedPgSchema::create(4).await;

    let cols: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT column_name, column_default \
         FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = 'opaque_resources'",
    )
    .fetch_all(&iso.pool)
    .await
    .unwrap();
    let col_map: HashMap<String, Option<String>> = cols.into_iter().collect();

    for expected_col in [
        "current_blob_sha256",
        "prev_blob_sha256",
        "current_revision",
        "commitment_authority_seq",
        "commitment_signer_user_id",
        "commitment_signer_root_generation",
        "commitment_signer_roster_seq",
        "commitment_signer_device_id",
        "commitment_signature_algorithm",
        "commitment_signature",
        "commitment_pq_signature",
    ] {
        assert!(
            col_map.contains_key(expected_col),
            "opaque_resources missing column `{expected_col}`"
        );
    }
    assert!(
        col_map["current_revision"]
            .as_deref()
            .is_some_and(|d| d.contains('1')),
        "current_revision must default to 1: {:?}",
        col_map["current_revision"]
    );

    let constraints: Vec<(String, String)> = sqlx::query_as(
        "SELECT conname, pg_get_constraintdef(oid) \
         FROM pg_constraint \
         WHERE conrelid = 'opaque_resources'::regclass",
    )
    .fetch_all(&iso.pool)
    .await
    .unwrap();
    let con_map: HashMap<String, String> = constraints.into_iter().collect();
    assert!(
        con_map.contains_key("chk_opaque_resources_commitment_consistency"),
        "missing chk_opaque_resources_commitment_consistency"
    );
    let fk_def = con_map
        .get("fk_opaque_resources_commitment_authority")
        .expect("missing fk_opaque_resources_commitment_authority");
    assert!(
        fk_def.contains("workspace_authority_statements") && fk_def.contains("ON DELETE RESTRICT"),
        "unexpected FK def: {fk_def}"
    );

    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f03_05_live_pg_catalog_audit_log_checkpoints_12_columns_uniques_fk_and_indexes() {
    let iso = IsolatedPgSchema::create(4).await;

    let cols: BTreeSet<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = 'audit_log_checkpoints'",
    )
    .fetch_all(&iso.pool)
    .await
    .unwrap()
    .into_iter()
    .collect();

    for expected in [
        "checkpoint_id",
        "head_seq",
        "head_entry_hash",
        "prev_checkpoint_hash",
        "checkpoint_hash",
        "signer_key_id",
        "signature_algorithm",
        "signature",
        "pq_signature",
        "external_anchor_uri",
        "external_anchor_receipt",
        "captured_at",
    ] {
        assert!(
            cols.contains(expected),
            "audit_log_checkpoints missing `{expected}`"
        );
    }

    let indexes: HashMap<String, String> = sqlx::query_as(
        "SELECT indexname, indexdef FROM pg_indexes \
         WHERE schemaname = current_schema() AND tablename = 'audit_log_checkpoints'",
    )
    .fetch_all(&iso.pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    assert!(indexes.contains_key("idx_audit_log_checkpoints_head_seq"));
    let unanchored_def = indexes
        .get("idx_audit_log_checkpoints_unanchored")
        .expect("missing idx_audit_log_checkpoints_unanchored");
    assert!(
        unanchored_def.contains("external_anchor_uri IS NULL"),
        "unexpected partial index def: {unanchored_def}"
    );

    let fk_defs: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
         WHERE conrelid = 'audit_log_checkpoints'::regclass AND contype = 'f'",
    )
    .fetch_all(&iso.pool)
    .await
    .unwrap();
    assert!(
        fk_defs
            .iter()
            .any(|d| d.contains("audit_log(seq)") && d.contains("ON DELETE RESTRICT")),
        "expected audit_log(seq) ON DELETE RESTRICT FK, got {fk_defs:?}"
    );

    iso.cleanup().await;
}

// ===========================================================================
// Live-PG F3 Tier 2: DB-Level Constraint Probes (SQLSTATE 23514/23503/23505)
// ===========================================================================

async fn seed_pg_base_entities(pool: &PgPool) -> (String, String, String) {
    let now = Utc::now();
    let uid = "usr_pg_c1".to_owned();
    let dev_id = "dev_pg_c1".to_owned();
    let ws_id = "ws_pg_c1".to_owned();

    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at) \
         VALUES ($1, 'pg_c1@veil.test', '$argon2id$v=19$m=1024,t=1,p=1$AAAA$BBBB', 'user', 'active', 1, $2, $2)",
    )
    .bind(&uid)
    .bind(now)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO device_public_keys (device_id, user_id, public_key_x25519, public_key_ed25519, algorithm, status, trust_posture, hardware_isolation_posture, enrolled_at) \
         VALUES ($1, $2, $3, $4, 'x25519', 'active', 'trusted', 'software_only', $5)",
    )
    .bind(&dev_id)
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .bind(now)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, genesis_wk_version, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature_algorithm, signature, issued_at, recorded_at) \
         VALUES ($1, 1, 1, $2, $3, $4, $5, 'ed25519', $6, $7, $7)",
    )
    .bind(&ws_id)
    .bind(&[0u8; 32][..])
    .bind(&[0x33u8; 32][..])
    .bind(&uid)
    .bind(&b"payload"[..])
    .bind(&[0x55u8; 64][..])
    .bind(now)
    .execute(pool)
    .await
    .unwrap();

    (ws_id, uid, dev_id)
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f03_01_live_pg_chk_commitment_consistency_rejects_partial_rows_23514() {
    let iso = IsolatedPgSchema::create(4).await;
    let (ws_id, uid, _dev_id) = seed_pg_base_entities(&iso.pool).await;
    let now = Utc::now();

    let err = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, created_at, updated_at) \
         VALUES ($1, 'res_partial_1', 'blob_1', 1, $2, $3, $4, $4)",
    )
    .bind(&ws_id)
    .bind(&uid)
    .bind(&[0xAAu8; 32][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err, "23514", "partial commitment row");

    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f03_02_live_pg_length_positivity_and_alg_checks_reject_bad_values_23514() {
    let iso = IsolatedPgSchema::create(4).await;
    let (ws_id, uid, dev_id) = seed_pg_base_entities(&iso.pool).await;
    let now = Utc::now();

    // 1. 31-byte current_blob_sha256 -> 23514
    let e1 = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, prev_blob_sha256, current_revision, \
          commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, \
          commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, created_at, updated_at) \
         VALUES ($1, 'r1', 'b1', 1, $4, $2, $3, 1, 1, $4, 1, 1, $5, 'ed25519', $6, $7, $7)",
    )
    .bind(&ws_id)
    .bind(&[0x11u8; 31][..])
    .bind(&[0u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0x22u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e1, "23514", "31-byte sha256");

    // 2. 63-byte commitment_signature -> 23514
    let e2 = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, prev_blob_sha256, current_revision, \
          commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, \
          commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, created_at, updated_at) \
         VALUES ($1, 'r2', 'b2', 1, $4, $2, $3, 1, 1, $4, 1, 1, $5, 'ed25519', $6, $7, $7)",
    )
    .bind(&ws_id)
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0x22u8; 63][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e2, "23514", "63-byte sig");

    // 3. current_revision = 0 -> 23514
    let e3 = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_revision, created_at, updated_at) \
         VALUES ($1, 'r3', 'b3', 1, $2, 0, $3, $3)",
    )
    .bind(&ws_id)
    .bind(&uid)
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e3, "23514", "current_revision = 0");

    // 4. commitment_signature_algorithm = 'rsa' -> 23514
    let e4 = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, prev_blob_sha256, current_revision, \
          commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, \
          commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, created_at, updated_at) \
         VALUES ($1, 'r4', 'b4', 1, $4, $2, $3, 1, 1, $4, 1, 1, $5, 'rsa', $6, $7, $7)",
    )
    .bind(&ws_id)
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0x22u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e4, "23514", "alg=rsa");

    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f03_03_live_pg_phase2_pq_signature_checks_23514() {
    let iso = IsolatedPgSchema::create(4).await;
    let (ws_id, uid, dev_id) = seed_pg_base_entities(&iso.pool).await;
    let now = Utc::now();

    // 1. ed25519 with non-NULL commitment_pq_signature -> 23514
    let e1 = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, prev_blob_sha256, current_revision, \
          commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, \
          commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, commitment_pq_signature, created_at, updated_at) \
         VALUES ($1, 'pq1', 'b1', 1, $4, $2, $3, 1, 1, $4, 1, 1, $5, 'ed25519', $6, $7, $8, $8)",
    )
    .bind(&ws_id)
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0x22u8; 64][..])
    .bind(&vec![0x33u8; 3309][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e1, "23514", "ed25519 with non-NULL pq sig");

    // 2. ed25519-mldsa65 with NULL commitment_pq_signature -> 23514
    let e2 = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, prev_blob_sha256, current_revision, \
          commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, \
          commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, commitment_pq_signature, created_at, updated_at) \
         VALUES ($1, 'pq2', 'b2', 1, $4, $2, $3, 1, 1, $4, 1, 1, $5, 'ed25519-mldsa65', $6, NULL, $7, $7)",
    )
    .bind(&ws_id)
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0x22u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e2, "23514", "ed25519-mldsa65 with NULL pq sig");

    // 3. ed25519-mldsa65 with 3308-byte commitment_pq_signature -> 23514
    let e3 = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, prev_blob_sha256, current_revision, \
          commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, \
          commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, commitment_pq_signature, created_at, updated_at) \
         VALUES ($1, 'pq3', 'b3', 1, $4, $2, $3, 1, 1, $4, 1, 1, $5, 'ed25519-mldsa65', $6, $7, $8, $8)",
    )
    .bind(&ws_id)
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0x22u8; 64][..])
    .bind(&vec![0x33u8; 3308][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e3, "23514", "ed25519-mldsa65 with 3308-byte pq sig");

    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f03_04_live_pg_composite_match_simple_fk_and_on_delete_restrict_23503() {
    let iso = IsolatedPgSchema::create(4).await;
    let (ws_id, uid, dev_id) = seed_pg_base_entities(&iso.pool).await;
    let now = Utc::now();

    // 1. MATCH SIMPLE allows (workspace_id, NULL) on uncommitted row even for a ws without authority
    sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, created_at, updated_at) \
         VALUES ('ws_no_auth', 'res_uncomm', 'b_uncomm', 1, $1, $2, $2)",
    )
    .bind(&uid)
    .bind(now)
    .execute(&iso.pool)
    .await
    .expect("MATCH SIMPLE must allow NULL commitment_authority_seq");

    // 2. Non-existent (workspace_id, 999) rejected with 23503
    let e_fk = sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, prev_blob_sha256, current_revision, \
          commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, \
          commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, created_at, updated_at) \
         VALUES ($1, 'res_bad_fk', 'b_fk', 1, $4, $2, $3, 1, 999, $4, 1, 1, $5, 'ed25519', $6, $7, $7)",
    )
    .bind(&ws_id)
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0x22u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_fk, "23503", "non-existent commitment_authority_seq");

    // 3. Valid committed row referencing authority_seq=1 blocks DELETE on workspace_authority_statements (23503)
    sqlx::query(
        "INSERT INTO opaque_resources \
         (workspace_id, resource_id, current_blob_id, current_key_version, created_by, current_blob_sha256, prev_blob_sha256, current_revision, \
          commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, \
          commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, created_at, updated_at) \
         VALUES ($1, 'res_ok_fk', 'b_ok', 1, $4, $2, $3, 1, 1, $4, 1, 1, $5, 'ed25519', $6, $7, $7)",
    )
    .bind(&ws_id)
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0x22u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap();

    let e_del = sqlx::query(
        "DELETE FROM workspace_authority_statements WHERE workspace_id = $1 AND authority_seq = 1",
    )
    .bind(&ws_id)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_del, "23503", "ON DELETE RESTRICT on authority statement");

    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f03_05_live_pg_audit_log_checkpoints_constraints_23514_23505_23503() {
    let iso = IsolatedPgSchema::create(4).await;
    let pg_audit = PostgresAuditStore::new(iso.pool.clone());
    let now = truncate_to_micros(Utc::now());

    // Append 2 real audit rows (seq = 1, 2)
    let sys_actor = UserId::new("usr_pg_audit").unwrap();
    pg_audit
        .append_audit_event(NewAuditEvent::new(
            now,
            sys_actor.clone(),
            "ev_1",
            "allow",
            "OK",
            json!({}),
        ))
        .await
        .unwrap();
    pg_audit
        .append_audit_event(NewAuditEvent::new(
            now,
            sys_actor,
            "ev_2",
            "allow",
            "OK",
            json!({}),
        ))
        .await
        .unwrap();

    // 1. checkpoint_id = 0 -> 23514
    let e_zero = sqlx::query(
        "INSERT INTO audit_log_checkpoints \
         (checkpoint_id, head_seq, head_entry_hash, prev_checkpoint_hash, checkpoint_hash, signer_key_id, signature_algorithm, signature, captured_at) \
         VALUES (0, 1, $1, $2, $3, 'k1', 'ed25519', $4, $5)",
    )
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .bind(&[0x33u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_zero, "23514", "checkpoint_id = 0");

    // Insert valid checkpoint 1 at head_seq = 1
    sqlx::query(
        "INSERT INTO audit_log_checkpoints \
         (checkpoint_id, head_seq, head_entry_hash, prev_checkpoint_hash, checkpoint_hash, signer_key_id, signature_algorithm, signature, captured_at) \
         VALUES (1, 1, $1, $2, $3, 'k1', 'ed25519', $4, $5)",
    )
    .bind(&[0x11u8; 32][..])
    .bind(&[0u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .bind(&[0x33u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap();

    // 2. Duplicate head_seq = 1 -> 23505
    let e_dup_seq = sqlx::query(
        "INSERT INTO audit_log_checkpoints \
         (checkpoint_id, head_seq, head_entry_hash, prev_checkpoint_hash, checkpoint_hash, signer_key_id, signature_algorithm, signature, captured_at) \
         VALUES (2, 1, $1, $2, $3, 'k1', 'ed25519', $4, $5)",
    )
    .bind(&[0x11u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .bind(&[0x44u8; 32][..])
    .bind(&[0x33u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_dup_seq, "23505", "duplicate head_seq");

    // 3. Duplicate checkpoint_hash -> 23505
    let e_dup_hash = sqlx::query(
        "INSERT INTO audit_log_checkpoints \
         (checkpoint_id, head_seq, head_entry_hash, prev_checkpoint_hash, checkpoint_hash, signer_key_id, signature_algorithm, signature, captured_at) \
         VALUES (2, 2, $1, $2, $3, 'k1', 'ed25519', $4, $5)",
    )
    .bind(&[0x11u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .bind(&[0x22u8; 32][..]) // duplicate checkpoint_hash!
    .bind(&[0x33u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_dup_hash, "23505", "duplicate checkpoint_hash");

    // 4. Non-existent head_seq = 999 -> 23503
    let e_bad_seq = sqlx::query(
        "INSERT INTO audit_log_checkpoints \
         (checkpoint_id, head_seq, head_entry_hash, prev_checkpoint_hash, checkpoint_hash, signer_key_id, signature_algorithm, signature, captured_at) \
         VALUES (2, 999, $1, $2, $3, 'k1', 'ed25519', $4, $5)",
    )
    .bind(&[0x11u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .bind(&[0x55u8; 32][..])
    .bind(&[0x33u8; 64][..])
    .bind(now)
    .execute(&iso.pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_bad_seq, "23503", "non-existent head_seq");

    // 5. Deleting audit_log row referenced by checkpoint -> ON DELETE RESTRICT 23503
    let e_del = sqlx::query("DELETE FROM audit_log WHERE seq = 1")
        .execute(&iso.pool)
        .await
        .unwrap_err();
    assert_pg_sqlstate(&e_del, "23503", "ON DELETE RESTRICT on audit_log");

    iso.cleanup().await;
}

// ===========================================================================
// Live-PG T1-F17-05, T3-08, T3-09, T4-05 (Audit Checkpoints on Live PG 16)
// ===========================================================================

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f17_05_live_pg_repeatable_read_checkpoint_snapshot_consistency() {
    let iso = IsolatedPgSchema::create(16).await;
    let clock = Arc::new(SubSecClock::new(1_770_300_000, 123_456_789));
    let srv = Arc::new(
        LiveServer::spawn_pg(
            iso.pool.clone(),
            HashMap::from([(
                "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
                "3".to_owned(),
            )]),
            Arc::clone(&clock),
        )
        .await,
    );
    let admin = Arc::new(provision_actor(&srv, "pg_rr_admin", "AdminPass123!@#", true).await);
    let admin_dev = Arc::new(enroll_device(&srv, &admin, "dev_pg_rr_1").await);

    // Concurrently write audit events & capture checkpoints while hammering REPEATABLE READ GET
    let srv_w = Arc::clone(&srv);
    let writer = tokio::spawn(async move {
        for i in 0..12 {
            let (st, b) = send_req(
                &srv_w.client,
                &srv_w.base_url,
                &srv_w.clock,
                Method::POST,
                "/v1/auth/register",
                None,
                false,
                None,
                Some(json!({
                    "username": format!("pg_rr_u_{i}"),
                    "password": "UserPass123!@#",
                })),
            )
            .await;
            assert_no_http_deadlock(st, &b, "rr writer");
            assert_eq!(st, StatusCode::CREATED);
        }
    });

    let vk: Ed25519VerifyingKey = *srv.state.audit_checkpoints.signer().verifying_key();
    for _ in 0..10 {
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
        assert_no_http_deadlock(st, &body, "rr reader");
        assert_eq!(st, StatusCode::OK, "{body}");
        let snap: AuditCheckpointSnapshotResponse = serde_json::from_value(body).unwrap();
        // Mutually consistent snapshot invariant: head_seq == last entry seq, latest_checkpoint.head_seq <= head_seq
        assert_eq!(
            snap.chain_entries_segment.last().map(|e| e.seq),
            Some(snap.head_seq)
        );
        verify_audit_chain_segment(&snap.chain_entries_segment, 1, GENESIS_AUDIT_HASH).unwrap();
        if let Some(ref latest) = snap.latest_checkpoint {
            assert!(latest.head_seq <= snap.head_seq);
            let signed = latest.to_signed_audit_checkpoint().unwrap();
            veil_core::crypto::verify_audit_checkpoint(&signed, &vk).unwrap();
        }
    }

    writer.await.unwrap();
    drop(srv);
    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_08_live_pg_s3_worm_412_recovery_vs_tampered_conflict() {
    let iso = IsolatedPgSchema::create(8).await;
    let s3 = MockWormS3Server::start("veil-pg-t3-08").await;
    s3.set_mode(MockS3Mode::CrashAfterStoreOnce { crashed: false })
        .await;
    let clock = Arc::new(SubSecClock::new(1_770_310_000, 321_654_987));
    let srv = LiveServer::spawn_pg(iso.pool.clone(), s3_env(&s3), Arc::clone(&clock)).await;

    let _admin = provision_actor(&srv, "pg_t3_08_admin", "AdminPass123!@#", true).await;
    // First flush crashes after S3 store -> DB stays unanchored
    let r1 = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(r1.failures, 1);
    assert_eq!(
        srv.state
            .audit_store
            .list_unanchored_checkpoints(10)
            .await
            .unwrap()
            .len(),
        1
    );

    // Retry recovers idempotently via 412 GET + constant-time hash+sig verification!
    let r2 = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(r2.anchored, 1);
    assert!(s3.get_count().await >= 1);
    assert_eq!(
        srv.state
            .audit_store
            .list_unanchored_checkpoints(10)
            .await
            .unwrap(),
        Vec::new()
    );

    // Tampered 412 must trigger AUDIT_ANCHOR_CONFLICT and keep external_anchor_uri IS NULL in PG!
    clock.advance_secs(5);
    srv.state
        .audit_store
        .append_audit_event(NewAuditEvent::new(
            clock.now(),
            UserId::new("usr_pg_t3_08").unwrap(),
            "pg_t3_08_ev",
            "allow",
            "OK",
            json!({}),
        ))
        .await
        .unwrap();
    let c2 = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap()
        .unwrap();
    let mut forged = c2.to_signed_audit_checkpoint();
    forged.checkpoint_hash[0] ^= 0x01;
    s3.set_mode(MockS3Mode::TamperedPreexisting412 {
        forged_body: serde_json::to_vec(&forged).unwrap(),
    })
    .await;
    let r_conflict = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(r_conflict.conflicts, 1);
    assert_eq!(r_conflict.anchored, 0);
    let unanchored_uri: Option<String> = sqlx::query_scalar(
        "SELECT external_anchor_uri FROM audit_log_checkpoints WHERE checkpoint_id = $1",
    )
    .bind(i64::try_from(c2.checkpoint_id).unwrap())
    .fetch_one(&iso.pool)
    .await
    .unwrap();
    assert!(unanchored_uri.is_none());

    // B2: Mutated signature (identical checkpoint_hash!) on 412 GET must ALSO conflict & keep NULL in PG!
    let mut forged_sig = c2.to_signed_audit_checkpoint();
    let mut sig_bytes = *forged_sig.signature.as_bytes();
    sig_bytes[0] ^= 0x80;
    forged_sig.signature = Ed25519Signature::from_bytes(sig_bytes);
    assert_eq!(
        forged_sig.checkpoint_hash, c2.checkpoint_hash,
        "B2 must preserve identical checkpoint_hash while mutating signature"
    );
    s3.set_mode(MockS3Mode::TamperedPreexisting412 {
        forged_body: serde_json::to_vec(&forged_sig).unwrap(),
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
    let unanchored_uri_sig: Option<String> = sqlx::query_scalar(
        "SELECT external_anchor_uri FROM audit_log_checkpoints WHERE checkpoint_id = $1",
    )
    .bind(i64::try_from(c2.checkpoint_id).unwrap())
    .fetch_one(&iso.pool)
    .await
    .unwrap();
    assert!(
        unanchored_uri_sig.is_none(),
        "B2 mutated signature on 412 MUST keep external_anchor_uri IS NULL in live PG"
    );

    drop(srv);
    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_09_live_pg_advisory_lock_non_blocking_hold_until_released() {
    let iso = IsolatedPgSchema::create(16).await;
    let s3 = MockWormS3Server::start("veil-pg-t3-09").await;
    let put_started = Arc::new(Notify::new());
    let release_put = Arc::new(Notify::new());
    s3.set_mode(MockS3Mode::HoldUntilReleased {
        put_started: Arc::clone(&put_started),
        release_put: Arc::clone(&release_put),
    })
    .await;

    let clock = Arc::new(SubSecClock::new(1_770_320_000, 0));
    let srv =
        Arc::new(LiveServer::spawn_pg(iso.pool.clone(), s3_env(&s3), Arc::clone(&clock)).await);
    let admin = Arc::new(provision_actor(&srv, "pg_t3_09_admin", "AdminPass123!@#", true).await);
    let admin_dev = Arc::new(enroll_device(&srv, &admin, "dev_pg_t3_09").await);
    assert_ne!(
        srv.state
            .audit_store
            .list_unanchored_checkpoints(10)
            .await
            .unwrap(),
        Vec::new()
    );

    let coord = srv.state.audit_checkpoints.clone();
    let flush_task = tokio::spawn(async move { coord.flush_unanchored_checkpoints_once().await });
    tokio::time::timeout(Duration::from_secs(5), put_started.notified())
        .await
        .expect("S3 PUT must start and block");

    // 10 concurrent PG audit-emitting HTTP mutations MUST complete while S3 PUT is held!
    let mut handles = Vec::new();
    for i in 0..10 {
        let srv_c = Arc::clone(&srv);
        let adm = Arc::clone(&admin);
        let dev = Arc::clone(&admin_dev);
        handles.push(tokio::spawn(async move {
            let (st, body) = send_req(
                &srv_c.client,
                &srv_c.base_url,
                &srv_c.clock,
                Method::POST,
                &format!("/v1/policies/ws_pg_hold_{i}/rules"),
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
        for h in handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("all 10 PG audit mutations must complete without waiting for S3 PUT");

    release_put.notify_one();
    let report = tokio::time::timeout(Duration::from_secs(5), flush_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(report.anchored >= 1);

    drop(srv);
    iso.cleanup().await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t4_05_live_pg_sink_outage_grace_window_503_and_412_recovery() {
    let iso = IsolatedPgSchema::create(8).await;
    let s3 = MockWormS3Server::start("veil-pg-t4-05").await;
    let clock = Arc::new(SubSecClock::new(1_770_330_000, 0));
    let mut env = s3_env(&s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED".to_owned(),
        "true".to_owned(),
    );
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_GRACE_SECS".to_owned(),
        "60".to_owned(),
    );
    let srv = LiveServer::spawn_pg(iso.pool.clone(), env, Arc::clone(&clock)).await;

    // 1. Anchor checkpoint 1 cleanly
    let admin = provision_actor(&srv, "pg_t4_05_admin", "AdminPass123!@#", true).await;
    let admin_dev = enroll_device(&srv, &admin, "dev_pg_t4_05").await;
    srv.state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(
        srv.state
            .audit_store
            .list_unanchored_checkpoints(10)
            .await
            .unwrap(),
        Vec::new()
    );

    // 2. Sink outage -> capture checkpoint 2 -> advance > 60s -> 503 AUDIT_ANCHORING_UNAVAILABLE
    s3.set_mode(MockS3Mode::Unavailable503).await;
    clock.advance_secs(5);
    let (st_c2, b_c2) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_pg_t4_05_c2/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_c2, StatusCode::CREATED, "{b_c2}");

    clock.advance_secs(61);
    let (st_503, b_503) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_pg_t4_05_blocked/rules",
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

    // 3. Recover via CrashAfterStoreOnce 412 -> mutations immediately resume!
    s3.set_mode(MockS3Mode::CrashAfterStoreOnce { crashed: false })
        .await;
    let r_crash = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert!(
        r_crash.failures >= 1,
        "CrashAfterStoreOnce first flush must record failure: {r_crash:?}"
    );
    let r_rec = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert_eq!(r_rec.anchored, 1);
    assert!(
        s3.get_count().await >= 1,
        "412 crash recovery must GET preexisting S3 object for hash+sig verification"
    );

    let (st_ok, b_ok) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/policies/ws_pg_t4_05_resumed/rules",
        Some(&admin),
        true,
        Some(&admin_dev),
        Some(json!({ "effect": "allow", "condition": { "type": "always" } })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::CREATED, "{b_ok}");

    // 4. Verify final GET /v1/admin/audit-log/checkpoint against external S3 WORM anchor!
    let s3_anchor = s3
        .get_stored_checkpoint(1)
        .await
        .expect("checkpoint 1 must be persisted in S3 WORM mock");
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
    .expect("recovered live-PG snapshot must verify cleanly against external S3 WORM anchor");

    drop(srv);
    iso.cleanup().await;
}

// ===========================================================================
// Live-PG T1-F04-05 & T3-11: Dual-Backend Semantic Parity Matrix
// ===========================================================================

#[derive(Debug, PartialEq, Eq)]
struct ParityTrace {
    create_status: u16,
    retrieve_rev1: Option<u64>,
    commit_status: u16,
    conflict_status: u16,
    conflict_code: Option<String>,
    viewer_commit_status: u16,
    rotate_status: u16,
    legacy_retrieve_rev: Option<u64>,
    legacy_backfill_status: u16,
    audit_ckpt_status: u16,
    audit_ckpt_has_latest: bool,
}

async fn run_parity_script(srv: &LiveServer) -> ParityTrace {
    let ws_id = "ws_parity_matrix";
    let owner = provision_actor(srv, "par_owner", "OwnerPass123!@#", true).await;
    let editor = provision_actor(srv, "par_editor", "EditorPass123!@#", false).await;
    let viewer = provision_actor(srv, "par_viewer", "ViewerPass123!@#", false).await;
    let owner_dev = enroll_device(srv, &owner, "dev_par_o").await;
    let editor_dev = enroll_device(srv, &editor, "dev_par_e").await;
    let viewer_dev = enroll_device(srv, &viewer, "dev_par_v").await;
    register_root_and_genesis_roster(srv, &owner, &owner_dev).await;
    register_root_and_genesis_roster(srv, &editor, &editor_dev).await;
    register_root_and_genesis_roster(srv, &viewer, &viewer_dev).await;

    let (role_st, role_b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/policies/{ws_id}/roles"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({ "user_id": owner.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(role_st, StatusCode::CREATED, "{role_b}");

    let auth_h = publish_authority(
        srv,
        &owner,
        &owner_dev,
        ws_id,
        1,
        1,
        [0u8; 32],
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&editor, WorkspaceAuthorityRole::Editor),
            (&viewer, WorkspaceAuthorityRole::Viewer),
        ],
    )
    .await;

    // Create committed manifest
    let wkek1 = [0xAAu8; 32];
    let recs = [&owner_dev, &editor_dev, &viewer_dev];
    let (wk1_json, _) = build_wkek_commitment_json(
        ws_id,
        1,
        [0u8; 32],
        1,
        auth_h,
        &wkek1,
        &recs,
        &owner,
        &owner_dev,
        srv.clock.now().timestamp(),
    );
    let m_sha = sha256_digest(b"par-man-1");
    let m_sig = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        1,
        "blob_par_m1",
        m_sha,
        [0u8; 32],
        1,
        &owner,
        &owner_dev,
    );
    let (m_st, m_b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": "blob_par_m1",
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": recs.iter().map(|d| wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, d, &wkek1)).collect::<Vec<_>>(),
            "wkek_commitment": wk1_json,
            "blob_ciphertext_sha256_hex": hex::encode(m_sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": m_sig,
        })),
    )
    .await;
    assert_eq!(m_st, StatusCode::CREATED, "{m_b}");

    // 1. Create committed doc
    let doc_id = "res_par_doc";
    let d_sha1 = sha256_digest(b"par-doc-1");
    let d_sig1 = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        1,
        1,
        "blob_par_d1",
        d_sha1,
        [0u8; 32],
        1,
        &editor,
        &editor_dev,
    );
    let (create_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/envelopes"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "current_blob_id": "blob_par_d1",
            "key_version": 1,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(d_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": d_sig1,
        })),
    )
    .await;

    // 2. Retrieve rev 1
    let (_, ret_body) = retrieve_envelopes_post(srv, &viewer, &viewer_dev, ws_id, doc_id).await;
    let retrieve_rev1 = ret_body["current_revision"].as_u64();

    // 3. CAS commit rev 1 -> 2
    let d_sha2 = sha256_digest(b"par-doc-2");
    let d_sig2 = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        1,
        2,
        "blob_par_d2",
        d_sha2,
        d_sha1,
        1,
        &editor,
        &editor_dev,
    );
    let (commit_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": "blob_par_d1",
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(d_sha1),
            "expected_revision": 1,
            "new_blob_id": "blob_par_d2",
            "new_blob_sha256_hex": hex::encode(d_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": d_sig2,
        })),
    )
    .await;

    // 4. Stale CAS conflict -> 409 COMMITMENT_CONFLICT
    let (conf_st, conf_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": "blob_par_d1",
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(d_sha1),
            "expected_revision": 1,
            "new_blob_id": "blob_par_stale",
            "new_blob_sha256_hex": hex::encode(d_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": d_sig2,
        })),
    )
    .await;

    // 5. Viewer commit -> 403
    let v_sha = sha256_digest(b"par-v");
    let v_sig = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        1,
        3,
        "blob_par_v",
        v_sha,
        d_sha2,
        1,
        &viewer,
        &viewer_dev,
    );
    let (viewer_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&viewer),
        true,
        Some(&viewer_dev),
        Some(json!({
            "expected_blob_id": "blob_par_d2",
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(d_sha2),
            "expected_revision": 2,
            "new_blob_id": "blob_par_v",
            "new_blob_sha256_hex": hex::encode(v_sha),
            "new_revision": 3,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": v_sig,
        })),
    )
    .await;

    // 6. Rotate doc kv 1 -> 2, rev 2 -> 3
    let d_sha3 = sha256_digest(b"par-doc-3");
    let d_sig3 = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        2,
        3,
        "blob_par_d3",
        d_sha3,
        d_sha2,
        1,
        &editor,
        &editor_dev,
    );
    let (rot_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "workspace_id": ws_id,
            "resource_id": doc_id,
            "new_blob_id": "blob_par_d3",
            "new_key_version": 2,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
            "new_blob_ciphertext_sha256_hex": hex::encode(d_sha3),
            "expected_revision": 2,
            "new_revision": 3,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": d_sig3,
        })),
    )
    .await;

    // 7. Legacy uncommitted doc -> None revision -> one-time backfill rev 5
    let leg_id = "res_par_legacy";
    let (l_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{leg_id}/envelopes"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "current_blob_id": "blob_par_leg1",
            "key_version": 1,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(l_st, StatusCode::CREATED);
    let (_, leg_ret) = retrieve_envelopes_post(srv, &viewer, &viewer_dev, ws_id, leg_id).await;
    let legacy_retrieve_rev = leg_ret["current_revision"].as_u64();

    let bf_sha = sha256_digest(b"par-bf-5");
    let bf_sig = sign_blob_commitment_b64(
        ws_id,
        leg_id,
        1,
        5,
        "blob_par_leg5",
        bf_sha,
        [0u8; 32],
        1,
        &editor,
        &editor_dev,
    );
    let (bf_st, _) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{leg_id}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": "blob_par_leg1",
            "expected_key_version": 1,
            "new_blob_id": "blob_par_leg5",
            "new_blob_sha256_hex": hex::encode(bf_sha),
            "new_revision": 5,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": bf_sig,
        })),
    )
    .await;

    // 8. Audit checkpoint + GET /v1/admin/audit-log/checkpoint
    let _ = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap();
    let (ck_st, ck_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&owner),
        true,
        Some(&owner_dev),
        None,
    )
    .await;

    ParityTrace {
        create_status: create_st.as_u16(),
        retrieve_rev1,
        commit_status: commit_st.as_u16(),
        conflict_status: conf_st.as_u16(),
        conflict_code: conf_body["error"]["code"].as_str().map(ToOwned::to_owned),
        viewer_commit_status: viewer_st.as_u16(),
        rotate_status: rot_st.as_u16(),
        legacy_retrieve_rev,
        legacy_backfill_status: bf_st.as_u16(),
        audit_ckpt_status: ck_st.as_u16(),
        audit_ckpt_has_latest: !ck_body["latest_checkpoint"].is_null(),
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f04_05_and_t3_11_live_pg_vs_inmemory_semantic_parity_matrix() {
    let iso = IsolatedPgSchema::create(8).await;
    let clock_pg = Arc::new(SubSecClock::new(1_770_340_000, 0));
    let clock_mem = Arc::new(SubSecClock::new(1_770_340_000, 0));

    let pg_srv = LiveServer::spawn_pg(iso.pool.clone(), HashMap::new(), clock_pg).await;
    let mem_srv = LiveServer::spawn_inmemory(HashMap::new(), clock_mem).await;

    let pg_trace = run_parity_script(&pg_srv).await;
    let mem_trace = run_parity_script(&mem_srv).await;

    assert_eq!(
        pg_trace, mem_trace,
        "PostgreSQL and InMemory semantic parity mismatch"
    );
    assert_eq!(pg_trace.create_status, 201);
    assert_eq!(pg_trace.retrieve_rev1, Some(1));
    assert_eq!(pg_trace.commit_status, 200);
    assert_eq!(pg_trace.conflict_status, 409);
    assert_eq!(
        pg_trace.conflict_code.as_deref(),
        Some("COMMITMENT_CONFLICT")
    );
    assert_eq!(pg_trace.viewer_commit_status, 403);
    assert_eq!(pg_trace.rotate_status, 200);
    assert_eq!(pg_trace.legacy_retrieve_rev, None);
    assert_eq!(pg_trace.legacy_backfill_status, 200);
    assert_eq!(pg_trace.audit_ckpt_status, 200);
    assert!(pg_trace.audit_ckpt_has_latest);

    drop(pg_srv);
    drop(mem_srv);
    iso.cleanup().await;
}

// ===========================================================================
// Live-PG T4-02: Compromised DB-Writer Rollback Tampering Attacks
// ===========================================================================

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t4_02_live_pg_compromised_db_writer_truncation_rewrite_and_mid_chain_tamper() {
    let iso = IsolatedPgSchema::create(8).await;
    let s3 = MockWormS3Server::start("veil-pg-t4-02").await;
    let clock = Arc::new(SubSecClock::new(1_770_350_000, 111_222_333));
    let mut env = s3_env(&s3);
    env.insert(
        "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
        "8".to_owned(),
    );

    let srv = LiveServer::spawn_pg(iso.pool.clone(), env, Arc::clone(&clock)).await;
    let vk: Ed25519VerifyingKey = *srv.state.audit_checkpoints.signer().verifying_key();
    let admin = provision_actor(&srv, "pg_t4_02_admin", "AdminPass123!@#", true).await;
    let admin_dev = enroll_device(&srv, &admin, "dev_pg_t4_02").await;

    // Generate audit_log rows seq = 1..>=25 and anchor checkpoints 1..=3 in external MockWormS3Server
    for i in 0..25 {
        clock.advance_secs(1);
        srv.state
            .audit_store
            .append_audit_event(NewAuditEvent::new(
                clock.now(),
                UserId::new(&admin.user_id).unwrap(),
                format!("t4_02_op_{i}"),
                "allow",
                "OK",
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
    let _ = srv
        .state
        .audit_checkpoints
        .capture_checkpoint_if_needed(true)
        .await
        .unwrap();
    let flush_rep = srv
        .state
        .audit_checkpoints
        .flush_unanchored_checkpoints_once()
        .await
        .unwrap();
    assert!(
        flush_rep.anchored >= 3,
        "expected >= 3 checkpoints anchored"
    );

    let ext_ckpt3 = s3
        .get_stored_checkpoint(3)
        .await
        .expect("checkpoint 3 must be stored in external WORM S3");
    assert!(ext_ckpt3.head_seq > 10);

    // Sanity check: honest DB verifies cleanly against external WORM checkpoint 3
    let (ok_st, ok_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        &format!(
            "/v1/admin/audit-log/checkpoint?since_seq={}&anchor_checkpoint_id=3&since_checkpoint_id=3",
            ext_ckpt3.head_seq
        ),
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK, "{ok_body}");
    let honest_snap: AuditCheckpointSnapshotResponse = serde_json::from_value(ok_body).unwrap();
    verify_audit_checkpoint_snapshot_against_anchor(&honest_snap, &vk, Some(&ext_ckpt3))
        .expect("honest snapshot must pass verification");

    // -----------------------------------------------------------------------
    // Attack 1: Tail Truncation (DELETE checkpoints > 1; DELETE audit_log WHERE seq > 10)
    // -----------------------------------------------------------------------
    sqlx::query("DELETE FROM audit_log_checkpoints WHERE checkpoint_id > 1")
        .execute(&iso.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_log WHERE seq > 10")
        .execute(&iso.pool)
        .await
        .unwrap();

    let (t1_st, t1_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        &format!(
            "/v1/admin/audit-log/checkpoint?since_seq={}&anchor_checkpoint_id=3&since_checkpoint_id=3",
            ext_ckpt3.head_seq
        ),
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(t1_st, StatusCode::OK, "{t1_body}");
    let trunc_snap: AuditCheckpointSnapshotResponse = serde_json::from_value(t1_body).unwrap();
    let err_trunc =
        verify_audit_checkpoint_snapshot_against_anchor(&trunc_snap, &vk, Some(&ext_ckpt3))
            .expect_err("tail truncation MUST be detected against external WORM checkpoint 3");
    assert_eq!(err_trunc.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // -----------------------------------------------------------------------
    // Attack 2: Full Table Rewrite (DELETE all checkpoints + audit_log, re-seed valid 1..30 chain & 3 valid checkpoints)
    // -----------------------------------------------------------------------
    sqlx::query("DELETE FROM audit_log_checkpoints")
        .execute(&iso.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_log")
        .execute(&iso.pool)
        .await
        .unwrap();
    sqlx::query("ALTER SEQUENCE audit_log_seq_seq RESTART WITH 1")
        .execute(&iso.pool)
        .await
        .unwrap();

    for i in 0..30 {
        clock.advance_secs(1);
        srv.state
            .audit_store
            .append_audit_event(NewAuditEvent::new(
                clock.now(),
                UserId::new(&admin.user_id).unwrap(),
                format!("rewritten_history_{i}"),
                "allow",
                "FORGED_OK",
                json!({}),
            ))
            .await
            .unwrap();
        if i == 7 || i == 15 || i == 25 {
            srv.state
                .audit_checkpoints
                .capture_checkpoint_if_needed(true)
                .await
                .unwrap();
        }
    }

    let (t2_full_st, t2_full_body) = send_req(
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
    assert_eq!(t2_full_st, StatusCode::OK, "{t2_full_body}");
    let full_rewrite_snap: AuditCheckpointSnapshotResponse =
        serde_json::from_value(t2_full_body).unwrap();
    verify_audit_checkpoint_snapshot_against_anchor(&full_rewrite_snap, &vk, None).expect(
        "rewritten DB chain must be 100% self-valid from genesis when verified without external WORM anchor",
    );

    let (t2_st, t2_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint?anchor_checkpoint_id=3&since_checkpoint_id=3",
        Some(&admin),
        true,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(t2_st, StatusCode::OK, "{t2_body}");
    let rewrite_snap: AuditCheckpointSnapshotResponse = serde_json::from_value(t2_body).unwrap();
    assert!(
        rewrite_snap.anchor_checkpoint.is_some(),
        "forged DB has a valid-looking checkpoint_id = 3"
    );
    let err_rewrite = verify_audit_checkpoint_snapshot_against_anchor(
        &rewrite_snap,
        &vk,
        Some(&ext_ckpt3),
    )
    .expect_err(
        "full table rewrite MUST be rejected due to checkpoint_hash mismatch against WORM copy",
    );
    assert_eq!(err_rewrite.code, AUDIT_ROLLBACK_DETECTED_CODE);

    // -----------------------------------------------------------------------
    // Attack 3: Mid-Chain Row Tamper (UPDATE audit_log SET reason_code = 'FORGED' WHERE seq = 5)
    // -----------------------------------------------------------------------
    sqlx::query("UPDATE audit_log SET reason_code = 'FORGED' WHERE seq = 5")
        .execute(&iso.pool)
        .await
        .unwrap();

    let tampered_entries = srv
        .state
        .audit_store
        .list_audit_entries(None)
        .await
        .unwrap();
    let chain_err = verify_audit_chain_segment(&tampered_entries, 1, GENESIS_AUDIT_HASH)
        .expect_err("mid-chain UPDATE MUST fail entry hash verification");
    assert!(matches!(
        chain_err,
        AuditChainViolation::EntryHashMismatch { seq: 5 }
    ));

    drop(srv);
    iso.cleanup().await;
}

// ===========================================================================
// Live-PG T4-03: High-Concurrency L1–L5 Lock-Hierarchy Stress (0 40P01 Deadlocks)
// ===========================================================================

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t4_03_live_pg_high_concurrency_l1_l5_lock_hierarchy_stress_zero_40p01() {
    let iso = IsolatedPgSchema::create(32).await;
    let clock = Arc::new(SubSecClock::new(1_770_360_000, 0));
    let srv = Arc::new(
        LiveServer::spawn_pg(
            iso.pool.clone(),
            HashMap::from([(
                "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
                "15".to_owned(),
            )]),
            Arc::clone(&clock),
        )
        .await,
    );

    let ws_id = "ws_pg_stress_l1_l5";
    let owner = Arc::new(provision_actor(&srv, "stress_owner", "OwnerPass123!@#", true).await);
    let admin = Arc::new(provision_actor(&srv, "stress_admin", "AdminPass123!@#", false).await);
    let editor = Arc::new(provision_actor(&srv, "stress_editor", "EditorPass123!@#", false).await);
    let viewer = Arc::new(provision_actor(&srv, "stress_viewer", "ViewerPass123!@#", false).await);
    let toggle_user =
        Arc::new(provision_actor(&srv, "stress_toggle", "TogglePass123!@#", false).await);
    let reset_user =
        Arc::new(provision_actor(&srv, "stress_reset", "ResetPass123!@#", false).await);

    let owner_dev = Arc::new(enroll_device(&srv, &owner, "dev_st_owner").await);
    let admin_dev = Arc::new(enroll_device(&srv, &admin, "dev_st_admin").await);
    let editor_dev = Arc::new(enroll_device(&srv, &editor, "dev_st_editor").await);
    let viewer_dev = Arc::new(enroll_device(&srv, &viewer, "dev_st_viewer").await);
    let toggle_dev = Arc::new(enroll_device(&srv, &toggle_user, "dev_st_toggle").await);
    let reset_dev = Arc::new(enroll_device(&srv, &reset_user, "dev_st_reset").await);

    register_root_and_genesis_roster(&srv, &owner, &owner_dev).await;
    register_root_and_genesis_roster(&srv, &admin, &admin_dev).await;
    register_root_and_genesis_roster(&srv, &editor, &editor_dev).await;
    let mut viewer_roster_hash = register_root_and_genesis_roster(&srv, &viewer, &viewer_dev).await;
    register_root_and_genesis_roster(&srv, &toggle_user, &toggle_dev).await;
    register_root_and_genesis_roster(&srv, &reset_user, &reset_dev).await;

    let (role_st, role_b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/policies/{ws_id}/roles"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({ "user_id": owner.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(role_st, StatusCode::CREATED, "{role_b}");

    let mut auth_seq = 1u64;
    let mut auth_hash = publish_authority(
        &srv,
        &owner,
        &owner_dev,
        ws_id,
        auth_seq,
        1,
        [0u8; 32],
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&admin, WorkspaceAuthorityRole::Admin),
            (&editor, WorkspaceAuthorityRole::Editor),
            (&viewer, WorkspaceAuthorityRole::Viewer),
            (&toggle_user, WorkspaceAuthorityRole::Editor),
        ],
    )
    .await;

    // Create committed manifest (rev 1, key_version 1) wrapping WKEK v1 for all 5 active members
    let wkek1 = [0xAAu8; 32];
    let recs_init = [
        &*owner_dev,
        &*admin_dev,
        &*editor_dev,
        &*viewer_dev,
        &*toggle_dev,
    ];
    let (wk1_json, mut wkek_commit_hash) = build_wkek_commitment_json(
        ws_id,
        1,
        [0u8; 32],
        1,
        auth_hash,
        &wkek1,
        &recs_init,
        &owner,
        &owner_dev,
        srv.clock.now().timestamp(),
    );
    let mut man_blob = "blob_st_man_1".to_owned();
    let mut man_sha = sha256_digest(b"st-man-1");
    let mut man_rev = 1u64;
    let mut man_kv = 1u32;
    let m_sig = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        1,
        &man_blob,
        man_sha,
        [0u8; 32],
        1,
        &owner,
        &owner_dev,
    );
    let (m_st, m_b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": man_blob,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": recs_init.iter().map(|d| wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, d, &wkek1)).collect::<Vec<_>>(),
            "wkek_commitment": wk1_json,
            "blob_ciphertext_sha256_hex": hex::encode(man_sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": m_sig,
        })),
    )
    .await;
    assert_eq!(m_st, StatusCode::CREATED, "{m_b}");

    // Create shared committed document (rev 1)
    let shared_doc = "res_st_shared_doc";
    let mut doc_blob = "blob_st_doc_1".to_owned();
    let mut doc_sha = sha256_digest(b"st-doc-1");
    let mut doc_rev = 1u64;
    let d_sig = sign_blob_commitment_b64(
        ws_id,
        shared_doc,
        1,
        1,
        &doc_blob,
        doc_sha,
        [0u8; 32],
        1,
        &editor,
        &editor_dev,
    );
    let (d_st, d_b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{shared_doc}/envelopes"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "current_blob_id": doc_blob,
            "key_version": 1,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(doc_sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": d_sig,
        })),
    )
    .await;
    assert_eq!(d_st, StatusCode::CREATED, "{d_b}");

    let mut viewer_roster_seq = 1u64;
    let mut viewer_entries = vec![viewer_dev.to_roster_entry()];
    let mut total_manifest_cas_winners = 0usize;
    let mut total_manifest_rotate_winners = 0usize;
    let mut total_doc_cas_winners = 0usize;

    // 20 high-concurrency rounds racing L1..L5 locks + AUDIT_LOG_ADVISORY_LOCK_KEY + REPEATABLE READ
    for round in 0u64..20 {
        srv.clock.advance_secs(1);

        // Pre-prepare fresh auxiliary device for roster revocation race (L4) on rounds % 4 == 0
        let aux_dev_opt: Option<(Arc<DeviceBundle>, Value)> = if round % 4 == 0 {
            let aux_sess = login_additional_session(&srv, &viewer).await;
            let aux =
                Arc::new(enroll_device(&srv, &aux_sess, &format!("dev_st_aux_{round}")).await);
            viewer_entries.push(aux.to_roster_entry());
            viewer_entries.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            viewer_roster_seq += 1;
            let add_stmt = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: viewer.user_id.clone(),
                    root_generation: 1,
                    roster_seq: viewer_roster_seq,
                    prev_hash: viewer_roster_hash,
                    issued_at: srv.clock.now().timestamp(),
                    entries: viewer_entries.clone(),
                },
                &viewer.rsk,
            )
            .unwrap();
            viewer_roster_hash = hash_device_roster_statement(&add_stmt).unwrap();
            let (ast, ab) = send_req(
                &srv.client,
                &srv.base_url,
                &srv.clock,
                Method::POST,
                "/v1/identity/roster",
                Some(&viewer),
                true,
                Some(&viewer_dev),
                Some(roster_to_json(&add_stmt)),
            )
            .await;
            assert_eq!(ast, StatusCode::CREATED, "{ab}");

            // Prepare revocation roster statement for the race!
            let rev_ts = srv.clock.now().timestamp();
            for entry in &mut viewer_entries {
                if entry.device_id == aux.device_id {
                    *entry = aux.to_revoked_roster_entry(rev_ts);
                }
            }
            viewer_roster_seq += 1;
            let rev_stmt = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: viewer.user_id.clone(),
                    root_generation: 1,
                    roster_seq: viewer_roster_seq,
                    prev_hash: viewer_roster_hash,
                    issued_at: rev_ts,
                    entries: viewer_entries.clone(),
                },
                &viewer.rsk,
            )
            .unwrap();
            viewer_roster_hash = hash_device_roster_statement(&rev_stmt).unwrap();
            Some((aux, roster_to_json(&rev_stmt)))
        } else {
            None
        };

        // 5th throwaway member (`toggle_user`) toggles every round under L1 (`POST .../authority`):
        //   round % 4 == 0: Editor -> Viewer (demotion; member count stays 5)
        //   round % 4 == 1: removed from workspace_roles (member count 5 -> 4)
        //   round % 4 == 2: re-added as Viewer (member count 4 -> 5)
        //   round % 4 == 3: Viewer -> Editor (promotion; member count stays 5)
        let toggle_present_before_round = round % 4 != 2;

        // Tasks per round:
        // 3 manifest CAS racers + 3 doc CAS racers + 1 manifest WKEK rotate + 1 create + 1 authority + 1 roster/reset + 1 ckpt capture + 1 ckpt GET = 12 concurrent tasks!
        let barrier = Arc::new(Barrier::new(12));

        // 3 concurrent manifest CAS writers (Owner, Admin, Editor)
        let mut man_handles = Vec::new();
        for (idx, (actor_ref, dev_ref)) in [
            (Arc::clone(&owner), Arc::clone(&owner_dev)),
            (Arc::clone(&admin), Arc::clone(&admin_dev)),
            (Arc::clone(&editor), Arc::clone(&editor_dev)),
        ]
        .into_iter()
        .enumerate()
        {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            let old_b = man_blob.clone();
            let old_s = man_sha;
            let cur_r = man_rev;
            let cur_kv = man_kv;
            let a_seq = auth_seq;
            man_handles.push(tokio::spawn(async move {
                let new_b = format!("blob_st_man_r{round}_{idx}");
                let new_s = sha256_digest(new_b.as_bytes());
                let sig = sign_blob_commitment_b64(
                    ws_id,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    cur_kv,
                    cur_r + 1,
                    &new_b,
                    new_s,
                    old_s,
                    a_seq,
                    &actor_ref,
                    &dev_ref,
                );
                bar.wait().await;
                let (st, body) = send_req(
                    &srv_c.client,
                    &srv_c.base_url,
                    &srv_c.clock,
                    Method::POST,
                    &format!(
                        "/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"
                    ),
                    Some(&actor_ref),
                    true,
                    Some(&dev_ref),
                    Some(json!({
                        "expected_blob_id": old_b,
                        "expected_key_version": cur_kv,
                        "expected_blob_sha256_hex": hex::encode(old_s),
                        "expected_revision": cur_r,
                        "new_blob_id": new_b,
                        "new_blob_sha256_hex": hex::encode(new_s),
                        "new_revision": cur_r + 1,
                        "commitment_signature_algorithm": "ed25519",
                        "commitment_authority_seq": a_seq,
                        "commitment_signer_root_generation": 1,
                        "commitment_signer_roster_seq": 1,
                        "commitment_signature_b64": sig,
                    })),
                )
                .await;
                assert_no_http_deadlock(st, &body, "manifest CAS racer");
                (st, body, new_b, new_s)
            }));
        }

        // 3 concurrent document CAS writers
        let mut doc_handles = Vec::new();
        for (idx, (actor_ref, dev_ref)) in [
            (Arc::clone(&owner), Arc::clone(&owner_dev)),
            (Arc::clone(&admin), Arc::clone(&admin_dev)),
            (Arc::clone(&editor), Arc::clone(&editor_dev)),
        ]
        .into_iter()
        .enumerate()
        {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            let old_b = doc_blob.clone();
            let old_s = doc_sha;
            let cur_r = doc_rev;
            let a_seq = auth_seq;
            doc_handles.push(tokio::spawn(async move {
                let new_b = format!("blob_st_doc_r{round}_{idx}");
                let new_s = sha256_digest(new_b.as_bytes());
                let sig = sign_blob_commitment_b64(
                    ws_id,
                    shared_doc,
                    1,
                    cur_r + 1,
                    &new_b,
                    new_s,
                    old_s,
                    a_seq,
                    &actor_ref,
                    &dev_ref,
                );
                bar.wait().await;
                let (st, body) = send_req(
                    &srv_c.client,
                    &srv_c.base_url,
                    &srv_c.clock,
                    Method::POST,
                    &format!("/v1/workspaces/{ws_id}/resources/{shared_doc}/commitment"),
                    Some(&actor_ref),
                    true,
                    Some(&dev_ref),
                    Some(json!({
                        "expected_blob_id": old_b,
                        "expected_key_version": 1,
                        "expected_blob_sha256_hex": hex::encode(old_s),
                        "expected_revision": cur_r,
                        "new_blob_id": new_b,
                        "new_blob_sha256_hex": hex::encode(new_s),
                        "new_revision": cur_r + 1,
                        "commitment_signature_algorithm": "ed25519",
                        "commitment_authority_seq": a_seq,
                        "commitment_signer_root_generation": 1,
                        "commitment_signer_roster_seq": 1,
                        "commitment_signature_b64": sig,
                    })),
                )
                .await;
                assert_no_http_deadlock(st, &body, "doc CAS racer");
                (st, body, new_b, new_s)
            }));
        }

        // Task 7: POST /v1/keys/rotate directly on WORKSPACE_MANIFEST_RESOURCE_ID (L1 -> L2 -> L3b -> L4 -> L5)
        // racing directly against the 3 manifest CAS writers, L1 authority mutations, and L4 roster revocations!
        let next_man_kv = man_kv + 1;
        let next_man_rev = man_rev + 1;
        let next_rot_blob = format!("blob_st_man_rot_r{round}_kv{next_man_kv}");
        let next_rot_sha = sha256_digest(next_rot_blob.as_bytes());
        let wkek_next = {
            let mut k = [0xC0u8; 32];
            k[0..8].copy_from_slice(&round.to_be_bytes());
            k[8..12].copy_from_slice(&next_man_kv.to_be_bytes());
            k
        };
        let mut rot_rec_refs: Vec<&DeviceBundle> =
            vec![&*owner_dev, &*admin_dev, &*editor_dev, &*viewer_dev];
        if toggle_present_before_round {
            rot_rec_refs.push(&*toggle_dev);
        }
        if let Some((ref aux_dev, _)) = aux_dev_opt {
            rot_rec_refs.push(&**aux_dev);
        }
        let (wkek_next_json, next_wkek_hash) = build_wkek_commitment_json(
            ws_id,
            next_man_kv,
            wkek_commit_hash,
            auth_seq,
            auth_hash,
            &wkek_next,
            &rot_rec_refs,
            &owner,
            &owner_dev,
            srv.clock.now().timestamp(),
        );
        let rot_envelopes: Vec<Value> = rot_rec_refs
            .iter()
            .map(|d| {
                wrap_envelope_json(
                    ws_id,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    next_man_kv,
                    d,
                    &wkek_next,
                )
            })
            .collect();
        let rot_handle = {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            let own = Arc::clone(&owner);
            let own_dev = Arc::clone(&owner_dev);
            let prev_s = man_sha;
            let exp_r = man_rev;
            let a_seq = auth_seq;
            let nb = next_rot_blob.clone();
            tokio::spawn(async move {
                let sig = sign_blob_commitment_b64(
                    ws_id,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    next_man_kv,
                    next_man_rev,
                    &nb,
                    next_rot_sha,
                    prev_s,
                    a_seq,
                    &own,
                    &own_dev,
                );
                bar.wait().await;
                let (st, body) = send_req(
                    &srv_c.client,
                    &srv_c.base_url,
                    &srv_c.clock,
                    Method::POST,
                    "/v1/keys/rotate",
                    Some(&own),
                    true,
                    Some(&own_dev),
                    Some(json!({
                        "workspace_id": ws_id,
                        "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                        "new_blob_id": nb,
                        "new_key_version": next_man_kv,
                        "device_id": own_dev.device_id,
                        "envelopes": rot_envelopes,
                        "wkek_commitment": wkek_next_json,
                        "new_blob_ciphertext_sha256_hex": hex::encode(next_rot_sha),
                        "expected_revision": exp_r,
                        "new_revision": next_man_rev,
                        "commitment_signature_algorithm": "ed25519",
                        "commitment_authority_seq": a_seq,
                        "commitment_signer_root_generation": 1,
                        "commitment_signer_roster_seq": 1,
                        "commitment_signature_b64": sig,
                    })),
                )
                .await;
                assert_no_http_deadlock(st, &body, "manifest WKEK rotate racer");
                (st, body, nb, next_rot_sha, next_man_kv, next_wkek_hash)
            })
        };

        // Task 8: POST .../envelopes committed create (alternates team-pool on even rounds
        // and per-device on odd rounds so both paths contend under L2/L3b/L4/L5!)
        let create_is_team_pool = round % 2 == 0;
        let create_handle = {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            let ed = Arc::clone(&editor);
            let ed_dev = Arc::clone(&editor_dev);
            let a_seq = auth_seq;
            let cur_wk_ver = man_kv;
            tokio::spawn(async move {
                let res_id = format!("res_st_new_{round}");
                let blob_id = format!("blob_st_new_{round}");
                let sha = sha256_digest(blob_id.as_bytes());
                let sig = sign_blob_commitment_b64(
                    ws_id, &res_id, 1, 1, &blob_id, sha, [0u8; 32], a_seq, &ed, &ed_dev,
                );
                let mut payload = json!({
                    "current_blob_id": blob_id,
                    "key_version": 1,
                    "device_id": ed_dev.device_id,
                    "blob_ciphertext_sha256_hex": hex::encode(sha),
                    "revision": 1,
                    "commitment_signature_algorithm": "ed25519",
                    "commitment_authority_seq": a_seq,
                    "commitment_signer_root_generation": 1,
                    "commitment_signer_roster_seq": 1,
                    "commitment_signature_b64": sig,
                });
                if create_is_team_pool {
                    payload.as_object_mut().unwrap().insert(
                        "workspace_wrapped_dek".to_owned(),
                        team_pool_dek_json(cur_wk_ver, 1),
                    );
                } else {
                    let dek = [0x55u8; 32];
                    payload.as_object_mut().unwrap().insert(
                        "envelopes".to_owned(),
                        json!([wrap_envelope_json(ws_id, &res_id, 1, &ed_dev, &dek)]),
                    );
                }
                bar.wait().await;
                let (st, body) = send_req(
                    &srv_c.client,
                    &srv_c.base_url,
                    &srv_c.clock,
                    Method::POST,
                    &format!("/v1/workspaces/{ws_id}/resources/{res_id}/envelopes"),
                    Some(&ed),
                    true,
                    Some(&ed_dev),
                    Some(payload),
                )
                .await;
                assert_no_http_deadlock(st, &body, "create racer");
                (st, body)
            })
        };

        // Task 9: L1 authority append — genuinely mutates workspace_roles for 5th throwaway member
        // (`Editor -> Viewer -> removed -> re-added as Viewer -> Editor`) under L1!
        let next_auth_seq = auth_seq + 1;
        let auth_handle = {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            let own = Arc::clone(&owner);
            let own_dev = Arc::clone(&owner_dev);
            let adm = Arc::clone(&admin);
            let ed = Arc::clone(&editor);
            let vw = Arc::clone(&viewer);
            let tog = Arc::clone(&toggle_user);
            let prev_ah = auth_hash;
            tokio::spawn(async move {
                let mut members = vec![
                    WorkspaceAuthorityMember {
                        user_id: own.user_id.clone(),
                        role: WorkspaceAuthorityRole::Owner,
                        member_root_pk: own.rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: adm.user_id.clone(),
                        role: WorkspaceAuthorityRole::Admin,
                        member_root_pk: adm.rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: ed.user_id.clone(),
                        role: WorkspaceAuthorityRole::Editor,
                        member_root_pk: ed.rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: vw.user_id.clone(),
                        role: WorkspaceAuthorityRole::Viewer,
                        member_root_pk: vw.rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                ];
                match round % 4 {
                    0 | 2 => {
                        // Round 0: demote toggle_user Editor -> Viewer; Round 2: re-add toggle_user as Viewer
                        members.push(WorkspaceAuthorityMember {
                            user_id: tog.user_id.clone(),
                            role: WorkspaceAuthorityRole::Viewer,
                            member_root_pk: tog.rsk.verifying_key().unwrap().as_bytes().to_vec(),
                        });
                    }
                    1 => {
                        // Round 1: remove toggle_user from workspace_roles under L1!
                    }
                    _ => {
                        // Round 3: promote toggle_user Viewer -> Editor
                        members.push(WorkspaceAuthorityMember {
                            user_id: tog.user_id.clone(),
                            role: WorkspaceAuthorityRole::Editor,
                            member_root_pk: tog.rsk.verifying_key().unwrap().as_bytes().to_vec(),
                        });
                    }
                }
                members.sort_by(|a, b| a.user_id.cmp(&b.user_id));
                let stmt = sign_workspace_authority_statement(
                    UnsignedWorkspaceAuthorityStatement {
                        workspace_id: ws_id.to_owned(),
                        authority_seq: next_auth_seq,
                        genesis_wk_version: 1,
                        prev_hash: prev_ah,
                        signer_user_id: own.user_id.clone(),
                        issued_at: srv_c.clock.now().timestamp(),
                        members,
                    },
                    &own.rsk,
                )
                .unwrap();
                let new_h = hash_workspace_authority_statement(&stmt).unwrap();
                bar.wait().await;
                let (st, body) = send_req(
                    &srv_c.client,
                    &srv_c.base_url,
                    &srv_c.clock,
                    Method::POST,
                    &format!("/v1/workspaces/{ws_id}/authority"),
                    Some(&own),
                    true,
                    Some(&own_dev),
                    Some(authority_to_json(&stmt)),
                )
                .await;
                assert_no_http_deadlock(st, &body, "authority L1 racer");
                assert_eq!(st, StatusCode::CREATED, "{body}");
                new_h
            })
        };

        // Task 10: L4 roster revocation OR L3b+L4 identity root reset
        let identity_handle = {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            let vw = Arc::clone(&viewer);
            let vw_dev = Arc::clone(&viewer_dev);
            let rst_u = Arc::clone(&reset_user);
            let own = Arc::clone(&owner);
            let own_dev = Arc::clone(&owner_dev);
            tokio::spawn(async move {
                if let Some((_aux_dev, rev_json)) = aux_dev_opt {
                    bar.wait().await;
                    let (st, body) = send_req(
                        &srv_c.client,
                        &srv_c.base_url,
                        &srv_c.clock,
                        Method::POST,
                        "/v1/identity/roster",
                        Some(&vw),
                        true,
                        Some(&vw_dev),
                        Some(rev_json),
                    )
                    .await;
                    assert_no_http_deadlock(st, &body, "roster L4 racer");
                    assert_eq!(st, StatusCode::CREATED, "{body}");
                } else if round == 10 {
                    // L3b + L4 admin account root reset on throwaway actor!
                    let new_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
                    bar.wait().await;
                    let (st, body) = send_req(
                        &srv_c.client,
                        &srv_c.base_url,
                        &srv_c.clock,
                        Method::POST,
                        "/v1/identity/root/reset",
                        Some(&own),
                        true,
                        Some(&own_dev),
                        Some(json!({
                            "user_id": rst_u.user_id,
                            "signature_algorithm": "ed25519",
                            "new_root_public_key_b64": BASE64_STANDARD.encode(new_rsk.verifying_key().unwrap().as_bytes()),
                        })),
                    )
                    .await;
                    assert_no_http_deadlock(st, &body, "root reset L3b+L4 racer");
                    assert!(
                        st == StatusCode::OK || st == StatusCode::CREATED,
                        "unexpected root reset status {st}: {body}"
                    );
                } else {
                    bar.wait().await;
                    let (st, body) =
                        retrieve_envelopes_post(&srv_c, &vw, &vw_dev, ws_id, shared_doc).await;
                    assert_no_http_deadlock(st, &body, "retrieve racer");
                    assert_eq!(st, StatusCode::OK, "{body}");
                }
            })
        };

        // Task 11: Audit checkpoint capture (AUDIT_LOG_ADVISORY_LOCK_KEY)
        let ckpt_cap_handle = {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            tokio::spawn(async move {
                bar.wait().await;
                let _ = srv_c
                    .state
                    .audit_checkpoints
                    .capture_checkpoint_if_needed(true)
                    .await
                    .expect("checkpoint capture must not deadlock");
            })
        };

        // Task 12: GET /v1/admin/audit-log/checkpoint (REPEATABLE READ READ ONLY)
        let ckpt_get_handle = {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            let own = Arc::clone(&owner);
            let own_dev = Arc::clone(&owner_dev);
            tokio::spawn(async move {
                bar.wait().await;
                let (st, body) = send_req(
                    &srv_c.client,
                    &srv_c.base_url,
                    &srv_c.clock,
                    Method::GET,
                    "/v1/admin/audit-log/checkpoint",
                    Some(&own),
                    true,
                    Some(&own_dev),
                    None,
                )
                .await;
                assert_no_http_deadlock(st, &body, "audit checkpoint GET racer");
                assert_eq!(st, StatusCode::OK, "{body}");
            })
        };

        // Collect deterministic CAS results across all 4 manifest racers (3 CAS + 1 WKEK rotate)
        // M-3: Concurrent member removal (`round % 4 == 1`) or device revocation (`round % 4 == 0`)
        // marks WKEK epoch `stale`, so manifest CAS racers may fail with `409 WKEK_EPOCH_STALE`
        // until a winning WKEK rotation advances `man_kv` and restores `active`.
        let mut man_cas_win = None;
        let mut man_cas_conflicts = 0usize;
        let mut man_cas_stale = 0usize;
        for h in man_handles {
            let (st, body, nb, ns) = h.await.unwrap();
            if st == StatusCode::OK {
                assert!(
                    man_cas_win.is_none(),
                    "at most 1 manifest CAS winner per round"
                );
                man_cas_win = Some((nb, ns));
            } else {
                assert_eq!(
                    st,
                    StatusCode::CONFLICT,
                    "manifest CAS loser must be 409: {body}"
                );
                match body["error"]["code"].as_str() {
                    Some("COMMITMENT_CONFLICT") => man_cas_conflicts += 1,
                    Some("WKEK_EPOCH_STALE") => man_cas_stale += 1,
                    other => panic!(
                        "manifest CAS 409 loser must return COMMITMENT_CONFLICT or WKEK_EPOCH_STALE, got {other:?}: {body}"
                    ),
                }
            }
        }

        let (rot_st, rot_body, rot_nb, rot_ns, rot_new_kv, rot_new_wkek_hash) =
            rot_handle.await.unwrap();
        let rot_won = if rot_st == StatusCode::OK {
            assert!(
                man_cas_win.is_none(),
                "manifest rotate winner and manifest CAS winner are mutually exclusive"
            );
            assert_eq!(
                man_cas_conflicts + man_cas_stale,
                3,
                "when manifest WKEK rotate wins, all 3 manifest CAS racers must lose with 409"
            );
            man_blob = rot_nb;
            man_sha = rot_ns;
            man_kv = rot_new_kv;
            wkek_commit_hash = rot_new_wkek_hash;
            man_rev += 1;
            total_manifest_rotate_winners += 1;
            true
        } else {
            assert_eq!(
                rot_st,
                StatusCode::CONFLICT,
                "manifest WKEK rotate loser must be 409: {rot_body}"
            );
            let rot_code = rot_body["error"]["code"].as_str();
            if round % 4 == 3 {
                // On round % 4 == 3 neither membership count nor active device set changes,
                // so a losing manifest rotate MUST fail strictly with COMMITMENT_CONFLICT!
                assert_eq!(
                    rot_code,
                    Some("COMMITMENT_CONFLICT"),
                    "manifest rotate loser on stable-membership round must return COMMITMENT_CONFLICT: {rot_body}"
                );
            } else {
                assert!(
                    matches!(
                        rot_code,
                        Some(
                            "COMMITMENT_CONFLICT"
                                | "RECIPIENT_NOT_IN_WORKSPACE"
                                | "ROTATION_ROSTER_INCOMPLETE"
                                | "DEVICE_KEY_REVOKED"
                        )
                    ),
                    "manifest rotate 409 loser returned unexpected error code: {rot_body}"
                );
            }
            if let Some((wb, ws_sha)) = man_cas_win {
                assert_eq!(man_cas_conflicts + man_cas_stale, 2);
                man_blob = wb;
                man_sha = ws_sha;
                man_rev += 1;
                total_manifest_cas_winners += 1;
            } else {
                assert!(
                    man_cas_stale > 0,
                    "all 3 manifest CAS racers can only lose alongside a losing WKEK rotate when WKEK epoch is stale"
                );
            }
            false
        };

        let mut doc_win = None;
        let mut doc_conflicts = 0usize;
        let mut doc_stale = 0usize;
        for h in doc_handles {
            let (st, body, nb, ns) = h.await.unwrap();
            if st == StatusCode::OK {
                assert!(doc_win.is_none(), "at most 1 doc CAS winner per round");
                doc_win = Some((nb, ns));
            } else {
                assert_eq!(st, StatusCode::CONFLICT, "doc loser must be 409: {body}");
                match body["error"]["code"].as_str() {
                    Some("COMMITMENT_CONFLICT") => doc_conflicts += 1,
                    Some("WKEK_EPOCH_STALE") => doc_stale += 1,
                    other => panic!(
                        "doc CAS 409 loser must return COMMITMENT_CONFLICT or WKEK_EPOCH_STALE, got {other:?}: {body}"
                    ),
                }
            }
        }
        if let Some((dwb, dws_sha)) = doc_win {
            assert_eq!(doc_conflicts + doc_stale, 2);
            doc_blob = dwb;
            doc_sha = dws_sha;
            doc_rev += 1;
            total_doc_cas_winners += 1;
        } else {
            assert!(
                doc_stale > 0,
                "all 3 team-pool doc CAS racers can only lose when WKEK epoch is stale"
            );
        }

        let (create_st, create_body) = create_handle.await.unwrap();
        if create_is_team_pool {
            // Concurrent member removal (`MEMBER_ROLE_REVOKED`) or device revocation marks the WKEK
            // epoch stale until a winning manifest WKEK rotation advances `man_kv`.
            let _ = rot_won;
            assert!(
                create_st == StatusCode::CREATED
                    || (create_st == StatusCode::CONFLICT
                        && matches!(
                            create_body["error"]["code"].as_str(),
                            Some("WKEK_EPOCH_STALE" | "STALE_WORKSPACE_KEY_VERSION")
                        )),
                "team-pool create racing against authority removal / roster revocation / WKEK rotate must be 201 or 409 WKEK_EPOCH_STALE/STALE_WORKSPACE_KEY_VERSION, got {create_st}: {create_body}"
            );
        } else {
            assert_eq!(create_st, StatusCode::CREATED, "{create_body}");
        }

        auth_hash = auth_handle.await.unwrap();
        auth_seq = next_auth_seq;
        identity_handle.await.unwrap();
        ckpt_cap_handle.await.unwrap();
        ckpt_get_handle.await.unwrap();
    }

    assert!(
        total_manifest_cas_winners + total_manifest_rotate_winners >= 5,
        "expected substantial manifest CAS/rotate progress across 20 rounds (got cas={total_manifest_cas_winners}, rot={total_manifest_rotate_winners})"
    );
    assert!(
        total_doc_cas_winners >= 1,
        "expected at least one team-pool doc CAS commit across 20 rounds"
    );
    assert_eq!(
        man_rev,
        1 + (total_manifest_cas_winners + total_manifest_rotate_winners) as u64
    );
    assert_eq!(doc_rev, 1 + total_doc_cas_winners as u64);

    // Verify all opaque_resources rows satisfy chk_opaque_resources_commitment_consistency & final revisions/kv
    let bad_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM opaque_resources \
         WHERE (current_blob_sha256 IS NULL) <> (commitment_signature IS NULL)",
    )
    .fetch_one(&iso.pool)
    .await
    .unwrap();
    assert_eq!(bad_rows, 0);

    let man_row = sqlx::query(
        "SELECT current_revision, current_key_version FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(ws_id)
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .fetch_one(&iso.pool)
    .await
    .unwrap();
    assert_eq!(
        man_row.get::<i64, _>("current_revision"),
        i64::try_from(man_rev).unwrap()
    );
    assert_eq!(
        man_row.get::<i32, _>("current_key_version"),
        i32::try_from(man_kv).unwrap()
    );

    let doc_row = sqlx::query(
        "SELECT current_revision FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(ws_id)
    .bind(shared_doc)
    .fetch_one(&iso.pool)
    .await
    .unwrap();
    assert_eq!(
        doc_row.get::<i64, _>("current_revision"),
        i64::try_from(doc_rev).unwrap()
    );

    // Final audit chain must be 100% intact across all concurrent transactions!
    let all_audit = srv
        .state
        .audit_store
        .list_audit_entries(None)
        .await
        .unwrap();
    assert!(all_audit.len() > 100);
    verify_audit_chain(&all_audit).expect("final PG audit chain must be 100% valid");

    drop(srv);
    iso.cleanup().await;
}
