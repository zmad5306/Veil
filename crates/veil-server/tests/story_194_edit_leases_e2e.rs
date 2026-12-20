//! Comprehensive opaque-box E2E test suite for GitHub Issue #194
//! (Zero-Knowledge Soft Edit Leases & Presence) — Server Layer (`F1`–`F8`, Tiers 1–4).
//!
//! Architecture & Discipline:
//! - Exercises real Axum routers over ephemeral loopback TCP (`127.0.0.1:0`) via `reqwest::Client`,
//!   real Ed25519 `DPoP` (`veil_core::dpop`), real Bearer JWT sessions, real TOTP step-up tokens,
//!   real ABAC evaluation, and deterministic `TestClock`.
//! - Dual-mode CI + Live PostgreSQL 16 execution:
//!   - `InMemory` + static tests run unconditionally (zero `#[ignore]`).
//!   - Live PostgreSQL 16 checks read `VEIL_TEST_DATABASE_URL`: when set, every PG test runs in an
//!     isolated ephemeral schema (`CREATE SCHEMA veil_t194_<uuid>`) that is always dropped via
//!     `DROP SCHEMA IF EXISTS ... CASCADE` in teardown; when unset, panics if
//!     `VEIL_REQUIRE_PG_TESTS=1` is set and returns cleanly otherwise for Postgres-less CI.
//! - Concurrency / ADR-005 deadlock stress tests (`T2-F03-04`, `T2-F03-05`, `T3-05`) live in
//!   `crates/veil-server/tests/story_194_edit_leases_pg_concurrency.rs`.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use veil_core::crypto::{
    ClientKeyPair, DeviceRosterEntry, Ed25519SigningKey, MemoryLockPolicy, RosterDeviceStatus,
    RosterKemAlgorithm, SigningAlgorithm, UnsignedDeviceRosterStatement,
    UnsignedWorkspaceAuthorityStatement, WorkspaceAuthorityMember, WorkspaceAuthorityRole,
    encode_device_roster_transcript, encode_workspace_authority_transcript,
    hash_device_roster_statement, hash_workspace_authority_statement, sha256_digest,
    sign_device_roster_statement, sign_workspace_authority_statement,
};
use veil_core::dpop::{
    DEVICE_ID_HEADER, DEVICE_SELF_POP_KEM_ALG_X25519, DPOP_HEADER, DPOP_NONCE_LEN,
    build_device_self_pop_transcript, build_http_dpop_transcript, canonicalize_dpop_path_and_query,
    encode_b64url_nopad, format_dpop_proof_header,
};
use veil_core::storage::BlobId;
use veil_core::{
    DEFAULT_EDIT_LEASE_TTL_SECS, DeviceId, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    MAX_EDIT_LEASE_TTL_SECS, MIN_EDIT_LEASE_TTL_SECS, ResourceId, UserId,
    WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId,
};

use veil_server::audit::{AuditLogEntry, verify_audit_chain};
use veil_server::auth::AccountStatus;
use veil_server::capability::ExchangeSessionManager;
use veil_server::config::{Argon2Config, DEFAULT_MAX_DEVICES_PER_USER, ServerConfig};
use veil_server::dpop::{DpopNonceStore, InMemoryDpopNonceStore};
use veil_server::http::{
    API_ROUTES, AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router,
};
use veil_server::keys::{OpaqueResourceRecord, WkekEpochStatus};
use veil_server::policy::{WorkspaceRole, WorkspaceRoleAssignment};
use veil_server::signed_rosters::{
    AppendDeviceRosterRequest, AppendWorkspaceAuthorityRequest, RegisterAccountRootRequest,
    ResetAccountRootRequest,
};
use veil_server::store::{
    AuditStore, Clock, IdentityStore, InMemoryAuditStore, InMemoryIdentityStore, KeyVaultStore,
    PolicyStore, PostgresIdentityStore, PostgresKeyVaultStore, PostgresPolicyStore, TestClock,
};

const TEST_BOOTSTRAP_TOKEN: &str = "bootstrap_story194_e2e_secret_0123456789abcdef";
const TEST_PASSWORD: &str = "CorrectHorseBatteryStaple99!";

const ZK_SENTINEL_FILENAME: &str = "TOP_SECRET_MERGER_2026.docx";
const ZK_SENTINEL_PATH: &str = "/Board/Secret/";
const ZK_SENTINEL_PLAINTEXT: &str = "CONFIDENTIAL_PLAINTEXT_SENTINEL";
const ZK_SENTINEL_TERM_SHEET: &str = "Acquisition_Term_Sheet.docx";

// ===========================================================================
// Shared Dual-Backend Opaque-Box Harness (InMemory + Live PostgreSQL 16)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseTestBackend {
    InMemory,
    Postgres,
}

fn maybe_pg_database_url() -> Option<String> {
    let require = std::env::var("VEIL_REQUIRE_PG_TESTS")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    match std::env::var("VEIL_TEST_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if require => {
            panic!("VEIL_REQUIRE_PG_TESTS=1 is set but VEIL_TEST_DATABASE_URL is missing")
        }
        _ => {
            eprintln!(
                "SKIP(pg): VEIL_TEST_DATABASE_URL unset (set VEIL_REQUIRE_PG_TESTS=1 to fail hard)"
            );
            None
        }
    }
}

fn active_backends() -> Vec<LeaseTestBackend> {
    let mut backends = vec![LeaseTestBackend::InMemory];
    if maybe_pg_database_url().is_some() {
        backends.push(LeaseTestBackend::Postgres);
    }
    backends
}

fn unique_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

fn gen_ed25519() -> Ed25519SigningKey {
    Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).expect("generate ed25519 key")
}

fn ed25519_pk_bytes(sk: &Ed25519SigningKey) -> [u8; 32] {
    *sk.verifying_key().unwrap().as_bytes()
}

fn totp_code_at(secret_b32: &str, now: DateTime<Utc>) -> String {
    let raw = Secret::Encoded(secret_b32.to_owned()).to_bytes().unwrap();
    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, raw, None, "test".to_owned()).unwrap();
    totp.generate(u64::try_from(now.timestamp()).unwrap())
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("resolve repository root")
        .to_path_buf()
}

fn parse_rfc3339(val: &Value, field: &str) -> DateTime<Utc> {
    let raw = val[field]
        .as_str()
        .unwrap_or_else(|| panic!("expected RFC3339 string for field `{field}` in {val}"));
    DateTime::parse_from_rfc3339(raw)
        .unwrap_or_else(|e| panic!("invalid RFC3339 `{raw}` for field `{field}`: {e}"))
        .with_timezone(&Utc)
}

fn assert_zero_knowledge_sentinels_absent(haystack: &str, context: &str) {
    for sentinel in [
        ZK_SENTINEL_FILENAME,
        ZK_SENTINEL_PATH,
        ZK_SENTINEL_PLAINTEXT,
        ZK_SENTINEL_TERM_SHEET,
    ] {
        assert!(
            !haystack.contains(sentinel),
            "Zero-Knowledge violation in {context}: leaked sentinel `{sentinel}`"
        );
    }
}

struct EnrolledDevice {
    device_id: String,
    x25519_pk: [u8; 32],
    ed25519_sk: Ed25519SigningKey,
    enrolled_at_secs: i64,
}

impl EnrolledDevice {
    fn sign_dpop(
        &self,
        method: &str,
        path_and_query: &str,
        bearer_token: &str,
        step_up_token: Option<&str>,
        body: &[u8],
        now: DateTime<Utc>,
    ) -> String {
        let (raw_path, raw_query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let canonical = canonicalize_dpop_path_and_query(raw_path, raw_query).unwrap();
        let mut nonce = [0u8; DPOP_NONCE_LEN];
        nonce[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        let ts_unix_secs = now.timestamp();
        let ts_ascii = ts_unix_secs.to_string();
        let nonce_b64url = encode_b64url_nopad(&nonce);
        let transcript = build_http_dpop_transcript(
            method,
            &canonical,
            &self.device_id,
            &ts_ascii,
            &nonce_b64url,
            bearer_token.as_bytes(),
            step_up_token.unwrap_or("").as_bytes(),
            body,
        );
        let sig = self.ed25519_sk.sign(&transcript).unwrap();
        format_dpop_proof_header(ts_unix_secs, &nonce, &sig).unwrap()
    }

    fn roster_entry(
        &self,
        status: RosterDeviceStatus,
        revoked_at: Option<i64>,
    ) -> DeviceRosterEntry {
        DeviceRosterEntry {
            device_id: self.device_id.clone(),
            status,
            kem_algorithm: RosterKemAlgorithm::X25519,
            public_key_x25519: self.x25519_pk,
            public_key_mlkem: Vec::new(),
            device_signing_pk: ed25519_pk_bytes(&self.ed25519_sk),
            enrolled_at: self.enrolled_at_secs,
            revoked_at,
        }
    }
}

struct TestActor {
    username: String,
    password: String,
    user_id: String,
    access_token: String,
    refresh_token: String,
    totp_secret: String,
    device: EnrolledDevice,
}

struct PgSchemaGuard {
    admin_pool: PgPool,
    scoped_pool: PgPool,
    schema_name: String,
}

impl PgSchemaGuard {
    async fn create(db_url: &str, max_connections: u32) -> Self {
        let schema_name = format!("veil_t194_{}", Uuid::new_v4().simple());
        let admin_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(db_url)
            .await
            .expect("connect postgres admin pool");
        sqlx::query(&format!("CREATE SCHEMA {schema_name}"))
            .execute(&admin_pool)
            .await
            .expect("create isolated schema");

        let schema_for_hook = schema_name.clone();
        let scoped_pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .after_connect(move |conn, _meta| {
                let s = schema_for_hook.clone();
                Box::pin(async move {
                    sqlx::Executor::execute(
                        conn,
                        format!("SET search_path TO {s}, public").as_str(),
                    )
                    .await?;
                    Ok(())
                })
            })
            .connect(db_url)
            .await
            .expect("connect scoped postgres pool");

        Self {
            admin_pool,
            scoped_pool,
            schema_name,
        }
    }

    async fn drop_schema(self) {
        self.scoped_pool.close().await;
        sqlx::query(&format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.schema_name
        ))
        .execute(&self.admin_pool)
        .await
        .expect("drop isolated schema");
        self.admin_pool.close().await;
    }
}

struct Story194Server {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    identity_store: Arc<dyn IdentityStore>,
    policy_store: Arc<dyn PolicyStore>,
    key_vault: Arc<dyn KeyVaultStore>,
    pg_guard: Option<PgSchemaGuard>,
    handle: tokio::task::JoinHandle<()>,
}

impl Story194Server {
    async fn spawn(backend: LeaseTestBackend) -> Self {
        Self::spawn_with_options(backend, true, 120, 60).await
    }

    async fn spawn_with_options(
        backend: LeaseTestBackend,
        require_device_pop: bool,
        edit_lease_rate_limit_max: u32,
        edit_lease_rate_limit_window_secs: i64,
    ) -> Self {
        let mut config = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some("44".repeat(32)),
            "VEIL_CAPABILITY_SIGNING_KEY" => Some("77".repeat(32)),
            "VEIL_ADMIN_BOOTSTRAP_TOKEN" => Some(TEST_BOOTSTRAP_TOKEN.to_owned()),
            "VEIL_REQUIRE_DEVICE_POP" => {
                Some(if require_device_pop { "true" } else { "false" }.to_owned())
            }
            "VEIL_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS" => {
                Some(edit_lease_rate_limit_max.to_string())
            }
            "VEIL_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS" => {
                Some(edit_lease_rate_limit_window_secs.to_string())
            }
            _ => None,
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.auth_rate_limit_max_requests = 500;

        let clock = Arc::new(TestClock::new(
            Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap(),
        ));

        let (state, identity_store, policy_store, key_vault, pg_guard) = match backend {
            LeaseTestBackend::InMemory => {
                let (id_store, pol_store, kv_store) =
                    InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
                let id_arc: Arc<dyn IdentityStore> = Arc::new(id_store);
                let pol_arc: Arc<dyn PolicyStore> = Arc::new(pol_store);
                let kv_arc: Arc<dyn KeyVaultStore> = Arc::new(kv_store);
                let audit_arc: Arc<dyn AuditStore> = Arc::new(InMemoryAuditStore::new());
                let exchange_sessions = Arc::new(ExchangeSessionManager::new());
                let dpop_nonces: Arc<dyn DpopNonceStore> = Arc::new(InMemoryDpopNonceStore::new());
                let state = AppState::with_all_stores_and_dpop(
                    Arc::new(config),
                    Arc::clone(&id_arc),
                    Arc::clone(&pol_arc),
                    Arc::clone(&kv_arc),
                    audit_arc,
                    exchange_sessions,
                    dpop_nonces,
                    Arc::clone(&clock) as Arc<dyn Clock>,
                )
                .unwrap();
                (state, id_arc, pol_arc, kv_arc, None)
            }
            LeaseTestBackend::Postgres => {
                let db_url = maybe_pg_database_url()
                    .expect("Postgres backend selected without VEIL_TEST_DATABASE_URL");
                let guard = PgSchemaGuard::create(&db_url, 16).await;
                let pg_id = Arc::new(PostgresIdentityStore::new(guard.scoped_pool.clone()));
                pg_id.migrate().await.expect("apply migrations");
                // Seed synthetic creator account so `seed_resource` satisfies `opaque_resources_created_by_fkey`.
                sqlx::query(
                    "INSERT INTO accounts (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at) \
                     VALUES ('usr_seed', 'usr_seed', 'hash', 'user', 'active', 1, $1, $1) ON CONFLICT (user_id) DO NOTHING",
                )
                .bind(clock.now())
                .execute(&guard.scoped_pool)
                .await
                .expect("seed usr_seed account");
                let pol_arc: Arc<dyn PolicyStore> =
                    Arc::new(PostgresPolicyStore::new(guard.scoped_pool.clone()));
                let kv_arc: Arc<dyn KeyVaultStore> =
                    Arc::new(PostgresKeyVaultStore::new(guard.scoped_pool.clone()));
                let id_arc: Arc<dyn IdentityStore> = Arc::clone(&pg_id) as Arc<dyn IdentityStore>;
                let state = AppState::with_postgres(
                    Arc::new(config),
                    pg_id,
                    Arc::clone(&clock) as Arc<dyn Clock>,
                )
                .unwrap();
                (state, id_arc, pol_arc, kv_arc, Some(guard))
            }
        };

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        Self {
            base_url: format!("http://{addr}"),
            client: Client::new(),
            clock,
            identity_store,
            policy_store,
            key_vault,
            pg_guard,
            handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    fn pg_pool(&self) -> Option<&PgPool> {
        self.pg_guard.as_ref().map(|g| &g.scoped_pool)
    }

    async fn teardown(self) {
        self.handle.abort();
        if let Some(guard) = self.pg_guard {
            guard.drop_schema().await;
        }
    }

    async fn provision_actor(
        &self,
        username: &str,
        bootstrap_admin: bool,
        device_id: &str,
    ) -> TestActor {
        let password = TEST_PASSWORD;
        if bootstrap_admin {
            let resp = self
                .client
                .post(self.url("/v1/admin/bootstrap"))
                .header(BOOTSTRAP_TOKEN_HEADER, TEST_BOOTSTRAP_TOKEN)
                .json(&json!({ "username": username, "password": password }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
        } else {
            let resp = self
                .client
                .post(self.url("/v1/auth/register"))
                .json(&json!({ "username": username, "password": password }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
        }

        let login_resp = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login_json: Value = login_resp.json().await.unwrap();
        let user_id = login_json["user_id"].as_str().unwrap().to_owned();
        let access_token = login_json["access_token"].as_str().unwrap().to_owned();
        let refresh_token = login_json["refresh_token"].as_str().unwrap().to_owned();

        let enroll_totp = self
            .client
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access_token)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(enroll_totp.status(), StatusCode::OK);
        let totp_json: Value = enroll_totp.json().await.unwrap();
        let totp_secret = totp_json["secret_base32"].as_str().unwrap().to_owned();

        let code = totp_code_at(&totp_secret, self.clock.now());
        let confirm_resp = self
            .client
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm_resp.status(), StatusCode::OK);
        let confirm_json: Value = confirm_resp.json().await.unwrap();
        let step_up_token = confirm_json["step_up_token"].as_str().unwrap().to_owned();

        let device = self
            .enroll_device(&user_id, &access_token, &step_up_token, device_id)
            .await;

        TestActor {
            username: username.to_owned(),
            password: password.to_owned(),
            user_id,
            access_token,
            refresh_token,
            totp_secret,
            device,
        }
    }

    async fn enroll_device(
        &self,
        user_id: &str,
        access_token: &str,
        step_up_token: &str,
        device_id: &str,
    ) -> EnrolledDevice {
        let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let x25519_pk = *kp.public_key().as_bytes();
        let ed25519_sk = gen_ed25519();
        let ed25519_pk = ed25519_pk_bytes(&ed25519_sk);
        let ts_unix_secs = self.clock.now().timestamp();
        let mut nonce = [0u8; DPOP_NONCE_LEN];
        nonce[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        let access_sha = sha256_digest(access_token.as_bytes());
        let step_up_sha = sha256_digest(step_up_token.as_bytes());
        let pop_transcript = build_device_self_pop_transcript(
            user_id,
            device_id,
            DEVICE_SELF_POP_KEM_ALG_X25519,
            &x25519_pk,
            &[],
            &ed25519_pk,
            &access_sha,
            &step_up_sha,
            ts_unix_secs,
            &nonce,
        );
        let pop_sig = ed25519_sk.sign(&pop_transcript).unwrap();

        let resp = self
            .client
            .post(self.url("/v1/devices/enroll"))
            .bearer_auth(access_token)
            .header(STEP_UP_HEADER, step_up_token)
            .json(&json!({
                "device_id": device_id,
                "label": format!("dev-{device_id}"),
                "algorithm": "x25519",
                "public_key_b64": BASE64_STANDARD.encode(x25519_pk),
                "public_key_ed25519_b64": BASE64_STANDARD.encode(ed25519_pk),
                "device_self_pop_ts_unix_secs": ts_unix_secs,
                "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
                "device_self_pop_sig_b64": BASE64_STANDARD.encode(pop_sig.as_bytes()),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        EnrolledDevice {
            device_id: device_id.to_owned(),
            x25519_pk,
            ed25519_sk,
            enrolled_at_secs: ts_unix_secs,
        }
    }

    async fn enroll_second_device_for(&self, actor: &TestActor, device_id: &str) -> TestActor {
        let login_resp = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": actor.username, "password": actor.password }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login_json: Value = login_resp.json().await.unwrap();
        let access_token = login_json["access_token"].as_str().unwrap().to_owned();
        let refresh_token = login_json["refresh_token"].as_str().unwrap().to_owned();

        self.clock.advance_secs(31);
        let code = totp_code_at(&actor.totp_secret, self.clock.now());
        let verify_resp = self
            .client
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::OK);
        let verify_json: Value = verify_resp.json().await.unwrap();
        let step_up_token = verify_json["step_up_token"].as_str().unwrap().to_owned();

        let device = self
            .enroll_device(&actor.user_id, &access_token, &step_up_token, device_id)
            .await;

        TestActor {
            username: actor.username.clone(),
            password: actor.password.clone(),
            user_id: actor.user_id.clone(),
            access_token,
            refresh_token,
            totp_secret: actor.totp_secret.clone(),
            device,
        }
    }

    async fn fresh_step_up(&self, actor: &TestActor) -> String {
        self.clock.advance_secs(31);
        let code = totp_code_at(&actor.totp_secret, self.clock.now());
        let verify_resp = self
            .client
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&actor.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::OK);
        let verify_json: Value = verify_resp.json().await.unwrap();
        verify_json["step_up_token"].as_str().unwrap().to_owned()
    }

    async fn seed_resource(&self, workspace_id: &str, resource_id: &str) {
        let now = self.clock.now();
        self.key_vault
            .create_opaque_resource(OpaqueResourceRecord {
                workspace_id: WorkspaceId::new(workspace_id).unwrap(),
                resource_id: ResourceId::new(resource_id).unwrap(),
                current_blob_id: BlobId::new(format!("blob_{}", Uuid::new_v4().simple())).unwrap(),
                current_key_version: 1,
                classification_tags: Vec::new(),
                wkek_epoch_status: WkekEpochStatus::Active,
                wkek_stale_reason: None,
                wkek_stale_since: None,
                current_blob_sha256: None,
                prev_blob_sha256: None,
                current_revision: 1,
                commitment_authority_seq: None,
                commitment_signer_user_id: None,
                commitment_signer_root_generation: None,
                commitment_signer_roster_seq: None,
                commitment_signer_device_id: None,
                commitment_signature_algorithm: None,
                commitment_signature: None,
                commitment_pq_signature: None,
                created_by: UserId::new("usr_seed").unwrap(),
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
    }

    async fn grant_role(
        &self,
        workspace_id: &str,
        resource_id: Option<&str>,
        user_id: &str,
        role: WorkspaceRole,
    ) {
        let now = self.clock.now();
        self.policy_store
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: WorkspaceId::new(workspace_id).unwrap(),
                resource_id: resource_id.map(|r| ResourceId::new(r).unwrap()),
                user_id: UserId::new(user_id).unwrap(),
                role,
                granted_by: UserId::new(user_id).unwrap(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    async fn dpop_request(
        &self,
        method: Method,
        path_and_query: &str,
        actor: &TestActor,
        step_up_token: Option<&str>,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> (StatusCode, Value, HeaderMap) {
        let dpop = actor.device.sign_dpop(
            method.as_str(),
            path_and_query,
            &actor.access_token,
            step_up_token,
            &body,
            self.clock.now(),
        );
        let mut req = self
            .client
            .request(method, self.url(path_and_query))
            .bearer_auth(&actor.access_token)
            .header(DEVICE_ID_HEADER, &actor.device.device_id)
            .header(DPOP_HEADER, dpop);
        if let Some(su) = step_up_token {
            req = req.header(STEP_UP_HEADER, su);
        }
        if let Some(ct) = content_type {
            req = req.header(reqwest::header::CONTENT_TYPE, ct);
        }
        let resp = req.body(body).send().await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap();
        let json_val: Value =
            serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
        (status, json_val, headers)
    }

    async fn post_lease(
        &self,
        actor: &TestActor,
        ws: &str,
        res: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value, HeaderMap) {
        let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
        match body {
            Some(v) => {
                let bytes = serde_json::to_vec(&v).unwrap();
                self.dpop_request(
                    Method::POST,
                    &path,
                    actor,
                    None,
                    bytes,
                    Some("application/json"),
                )
                .await
            }
            None => {
                self.dpop_request(Method::POST, &path, actor, None, Vec::new(), None)
                    .await
            }
        }
    }

    async fn delete_lease(
        &self,
        actor: &TestActor,
        ws: &str,
        res: &str,
        query: Option<&str>,
        step_up: Option<&str>,
    ) -> (StatusCode, Value, HeaderMap) {
        let path = match query {
            Some(q) => format!("/v1/workspaces/{ws}/resources/{res}/edit-lease?{q}"),
            None => format!("/v1/workspaces/{ws}/resources/{res}/edit-lease"),
        };
        self.dpop_request(Method::DELETE, &path, actor, step_up, Vec::new(), None)
            .await
    }

    async fn get_single_lease(
        &self,
        actor: &TestActor,
        ws: &str,
        res: &str,
    ) -> (StatusCode, Value, HeaderMap) {
        let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
        self.dpop_request(Method::GET, &path, actor, None, Vec::new(), None)
            .await
    }

    async fn get_workspace_leases(
        &self,
        actor: &TestActor,
        ws: &str,
        query: Option<&str>,
    ) -> (StatusCode, Value, HeaderMap) {
        let path = match query {
            Some(q) => format!("/v1/workspaces/{ws}/edit-leases?{q}"),
            None => format!("/v1/workspaces/{ws}/edit-leases"),
        };
        self.dpop_request(Method::GET, &path, actor, None, Vec::new(), None)
            .await
    }

    async fn fetch_and_verify_audit_log(&self, global_admin: &TestActor) -> Vec<AuditLogEntry> {
        let step_up = self.fresh_step_up(global_admin).await;
        let (st, body, _) = self
            .dpop_request(
                Method::GET,
                "/v1/admin/audit-log",
                global_admin,
                Some(&step_up),
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "GET /v1/admin/audit-log failed: {body}");
        let entries: Vec<AuditLogEntry> =
            serde_json::from_value(body["entries"].clone()).expect("deserialize AuditLogEntry vec");
        verify_audit_chain(&entries).expect("audit hash chain must verify cleanly");
        entries
    }
}

fn make_register_root_req(
    user_id: &str,
    rsk: &Ed25519SigningKey,
    devices: &[&EnrolledDevice],
    now: DateTime<Utc>,
) -> (RegisterAccountRootRequest, [u8; 32]) {
    let mut entries: Vec<DeviceRosterEntry> = devices
        .iter()
        .map(|d| d.roster_entry(RosterDeviceStatus::Active, None))
        .collect();
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: user_id.to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: now.timestamp(),
            entries,
        },
        rsk,
    )
    .unwrap();
    let canonical_payload = encode_device_roster_transcript(&stmt).unwrap();
    let statement_hash = hash_device_roster_statement(&stmt).unwrap();
    let req = RegisterAccountRootRequest {
        user_id: UserId::new(user_id).unwrap(),
        signature_algorithm: SigningAlgorithm::Ed25519,
        root_signing_pk_ed25519: ed25519_pk_bytes(rsk),
        pq_signing_pk: None,
        genesis_statement: stmt,
        canonical_payload,
        statement_hash,
        now,
    };
    (req, statement_hash)
}

#[allow(clippy::too_many_arguments)]
fn make_append_roster_req(
    user_id: &str,
    caller_device_id: &str,
    rsk: &Ed25519SigningKey,
    root_generation: u64,
    roster_seq: u64,
    prev_hash: [u8; 32],
    mut entries: Vec<DeviceRosterEntry>,
    now: DateTime<Utc>,
) -> (AppendDeviceRosterRequest, [u8; 32]) {
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: user_id.to_owned(),
            root_generation,
            roster_seq,
            prev_hash,
            issued_at: now.timestamp(),
            entries,
        },
        rsk,
    )
    .unwrap();
    let canonical_payload = encode_device_roster_transcript(&stmt).unwrap();
    let statement_hash = hash_device_roster_statement(&stmt).unwrap();
    let req = AppendDeviceRosterRequest {
        user_id: UserId::new(user_id).unwrap(),
        caller_device_id: DeviceId::new(caller_device_id).unwrap(),
        pending_recovery: None,
        statement: stmt,
        canonical_payload,
        statement_hash,
        now,
    };
    (req, statement_hash)
}

#[allow(clippy::too_many_arguments)]
fn make_append_authority_req(
    ws: &str,
    seq: u64,
    prev_hash: [u8; 32],
    signer_uid: &str,
    signer_rsk: &Ed25519SigningKey,
    members_raw: &[(&str, WorkspaceAuthorityRole, &Ed25519SigningKey)],
    now: DateTime<Utc>,
) -> (AppendWorkspaceAuthorityRequest, [u8; 32]) {
    let mut members: Vec<WorkspaceAuthorityMember> = members_raw
        .iter()
        .map(|(uid, role, rsk)| WorkspaceAuthorityMember {
            user_id: (*uid).to_owned(),
            role: *role,
            member_root_pk: ed25519_pk_bytes(rsk).to_vec(),
        })
        .collect();
    members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let stmt = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: seq,
            genesis_wk_version: 1,
            prev_hash,
            signer_user_id: signer_uid.to_owned(),
            issued_at: now.timestamp(),
            members,
        },
        signer_rsk,
    )
    .unwrap();
    let canonical_payload = encode_workspace_authority_transcript(&stmt).unwrap();
    let statement_hash = hash_workspace_authority_statement(&stmt).unwrap();
    let req = AppendWorkspaceAuthorityRequest {
        workspace_id: WorkspaceId::new(ws).unwrap(),
        caller_user_id: UserId::new(signer_uid).unwrap(),
        statement: stmt,
        canonical_payload,
        statement_hash,
        now,
    };
    (req, statement_hash)
}

/// Helper to seed direct-SQL parent rows in Postgres (account + device + `opaque_resource`)
/// for low-level Migration 0014 FK/CHECK constraint tests.
async fn pg_seed_direct_parents(
    pool: &PgPool,
    ws: &str,
    res: &str,
    uid: &str,
    dev: &str,
    now: DateTime<Utc>,
) {
    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at) \
         VALUES ($1, $2, 'hash', 'user', 'active', 1, $3, $3) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(uid)
    .bind(format!("u_{}", Uuid::new_v4().simple()))
    .bind(now)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO device_public_keys (device_id, user_id, public_key_x25519, algorithm, status, enrolled_at) \
         VALUES ($1, $2, $3, 'x25519', 'active', $4) ON CONFLICT (device_id) DO NOTHING",
    )
    .bind(dev)
    .bind(uid)
    .bind(vec![1u8; 32])
    .bind(now)
    .execute(pool)
    .await
    .unwrap();

    // Use a dedicated creator account for `opaque_resources.created_by` so deleting `uid`
    // in FK cascade tests exercises `document_edit_leases.holder_user_id ON DELETE CASCADE`.
    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at) \
         VALUES ('usr_res_creator', 'usr_res_creator', 'hash', 'user', 'active', 1, $1, $1) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(now)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO opaque_resources (workspace_id, resource_id, current_blob_id, current_key_version, created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, 1, 'usr_res_creator', $4, $4) ON CONFLICT (workspace_id, resource_id) DO NOTHING",
    )
    .bind(ws)
    .bind(res)
    .bind(format!("blob_{}", Uuid::new_v4().simple()))
    .bind(now)
    .execute(pool)
    .await
    .unwrap();
}

// ===========================================================================
// TIER 1 — Feature Coverage (40 Server Cases: F1–F8 × 5)
// ===========================================================================

// ---- F1: Migration 0014_document_edit_leases.sql ----

/// `T1-F01-01`: Fresh isolated Postgres 16 schema; `migrate()` creates `document_edit_leases`
/// with PK `(workspace_id, resource_id)` and all required `NOT NULL` columns.
#[tokio::test]
async fn t1_f01_01_migration_0014_creates_table_pk_and_not_null_columns() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let guard = PgSchemaGuard::create(&db_url, 4).await;
    let store = PostgresIdentityStore::new(guard.scoped_pool.clone());
    store.migrate().await.unwrap();

    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
         WHERE table_schema = $1 AND table_name = 'document_edit_leases')",
    )
    .bind(&guard.schema_name)
    .fetch_one(&guard.scoped_pool)
    .await
    .unwrap();
    assert!(exists, "document_edit_leases table must exist");

    let pk_cols: Vec<String> = sqlx::query_scalar(
        "SELECT kcu.column_name \
         FROM information_schema.table_constraints tc \
         JOIN information_schema.key_column_usage kcu \
           ON tc.constraint_name = kcu.constraint_name \
          AND tc.table_schema = kcu.table_schema \
         WHERE tc.table_schema = $1 \
           AND tc.table_name = 'document_edit_leases' \
           AND tc.constraint_type = 'PRIMARY KEY' \
         ORDER BY kcu.ordinal_position",
    )
    .bind(&guard.schema_name)
    .fetch_all(&guard.scoped_pool)
    .await
    .unwrap();
    assert_eq!(pk_cols, vec!["workspace_id", "resource_id"]);

    let cols: Vec<(String, String)> = sqlx::query_as(
        "SELECT column_name, is_nullable \
         FROM information_schema.columns \
         WHERE table_schema = $1 AND table_name = 'document_edit_leases'",
    )
    .bind(&guard.schema_name)
    .fetch_all(&guard.scoped_pool)
    .await
    .unwrap();
    for required in [
        "workspace_id",
        "resource_id",
        "holder_user_id",
        "holder_device_id",
        "lease_token",
        "acquired_at",
        "expires_at",
    ] {
        let found = cols.iter().find(|(c, _)| c == required);
        assert!(
            matches!(found, Some((_, nullable)) if nullable == "NO"),
            "column `{required}` must exist and be NOT NULL; got {found:?}"
        );
    }

    guard.drop_schema().await;
}

/// `T1-F01-02`: Disk SQL `0014_document_edit_leases.sql` has valid `;`-delimited DDL with zero
/// `DO $$` / `$$`; Postgres `_veil_schema_migrations` records 14 migrations with `(14, "0014_document_edit_leases")`.
#[tokio::test]
async fn t1_f01_02_migration_0014_sql_standalone_and_schema_migrations_recorded() {
    let sql_path =
        workspace_root().join("crates/veil-server/migrations/0014_document_edit_leases.sql");
    let raw_sql = std::fs::read_to_string(&sql_path).expect("read 0014 migration SQL from disk");
    assert!(
        !raw_sql.contains("DO $$"),
        "migration must not contain DO $$"
    );
    assert!(
        !raw_sql.contains("$$"),
        "migration must not contain $$ blocks"
    );

    let statements: Vec<&str> = raw_sql
        .split(';')
        .map(str::trim)
        .filter(|s| {
            let non_comment: String = s
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            !non_comment.is_empty()
        })
        .collect();
    assert!(
        statements.len() >= 4,
        "expected CREATE TABLE + 3 CREATE INDEX statements, found {}",
        statements.len()
    );

    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let guard = PgSchemaGuard::create(&db_url, 4).await;
    let store = PostgresIdentityStore::new(guard.scoped_pool.clone());
    store.migrate().await.unwrap();

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _veil_schema_migrations")
        .fetch_one(&guard.scoped_pool)
        .await
        .unwrap();
    assert_eq!(total, 14, "expected 14 applied migrations (1..=14)");

    let name: String =
        sqlx::query_scalar("SELECT name FROM _veil_schema_migrations WHERE version = 14")
            .fetch_one(&guard.scoped_pool)
            .await
            .unwrap();
    assert_eq!(name, "0014_document_edit_leases");

    guard.drop_schema().await;
}

/// `T1-F01-03`: Migrated Postgres 16 schema has dedicated indexes covering `(expires_at)`,
/// `(holder_user_id)`, and `(holder_device_id)`.
#[tokio::test]
async fn t1_f01_03_migration_0014_creates_required_indexes() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let guard = PgSchemaGuard::create(&db_url, 4).await;
    let store = PostgresIdentityStore::new(guard.scoped_pool.clone());
    store.migrate().await.unwrap();

    let index_defs: Vec<String> = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes \
         WHERE schemaname = $1 AND tablename = 'document_edit_leases'",
    )
    .bind(&guard.schema_name)
    .fetch_all(&guard.scoped_pool)
    .await
    .unwrap();

    for expected_col in ["(expires_at)", "(holder_user_id)", "(holder_device_id)"] {
        assert!(
            index_defs.iter().any(|d| d.contains(expected_col)),
            "missing dedicated index covering `{expected_col}` in {index_defs:?}"
        );
    }

    guard.drop_schema().await;
}

/// `T1-F01-04`: Acquire lease via HTTP `POST .../edit-lease` on Live Postgres 16 persists exact
/// opaque columns with non-empty `lease_token` and `expires_at > acquired_at`.
#[tokio::test]
async fn t1_f01_04_migration_0014_http_acquire_persists_opaque_row() {
    if maybe_pg_database_url().is_none() {
        return;
    }
    let srv = Story194Server::spawn(LeaseTestBackend::Postgres).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = unique_id("ws_alpha");
    let res = unique_id("res_doc_1");
    srv.seed_resource(&ws, &res).await;
    srv.grant_role(&ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(&alice, &ws, &res, Some(json!({ "ttl_secs": 120 })))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["acquired"], json!(true));
    let expected_token = body["lease_token"].as_str().unwrap().to_owned();

    let row: (String, String, String, String, String, DateTime<Utc>, DateTime<Utc>) =
        sqlx::query_as(
            "SELECT workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at \
             FROM document_edit_leases WHERE workspace_id = $1 AND resource_id = $2",
        )
        .bind(&ws)
        .bind(&res)
        .fetch_one(srv.pg_pool().unwrap())
        .await
        .unwrap();

    assert_eq!(row.0, ws);
    assert_eq!(row.1, res);
    assert_eq!(row.2, alice.user_id);
    assert_eq!(row.3, alice.device.device_id);
    assert_eq!(row.4, expected_token);
    assert_ne!(row.4, "");
    assert!(row.6 > row.5);

    srv.teardown().await;
}

/// `T1-F01-05`: Deleting parent rows in (a) `accounts`, (b) `device_public_keys`, and
/// (c) `opaque_resources` cascades automatically (`ON DELETE CASCADE`) to `document_edit_leases`.
#[tokio::test]
async fn t1_f01_05_migration_0014_fk_on_delete_cascade() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let guard = PgSchemaGuard::create(&db_url, 4).await;
    let store = PostgresIdentityStore::new(guard.scoped_pool.clone());
    store.migrate().await.unwrap();
    let pool = &guard.scoped_pool;
    let now = Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap();
    let exp = now + TimeDelta::seconds(120);

    // (a) Delete parent in `accounts`
    let (ws_a, res_a, uid_a, dev_a) = (
        unique_id("ws"),
        unique_id("res"),
        unique_id("usr"),
        unique_id("dev"),
    );
    pg_seed_direct_parents(pool, &ws_a, &res_a, &uid_a, &dev_a, now).await;
    sqlx::query(
        "INSERT INTO document_edit_leases (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
         VALUES ($1, $2, $3, $4, 'tok_a', $5, $6)",
    )
    .bind(&ws_a).bind(&res_a).bind(&uid_a).bind(&dev_a).bind(now).bind(exp)
    .execute(pool).await.unwrap();
    sqlx::query("DELETE FROM accounts WHERE user_id = $1")
        .bind(&uid_a)
        .execute(pool)
        .await
        .unwrap();
    let cnt_a: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM document_edit_leases WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(&ws_a)
    .bind(&res_a)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(cnt_a, 0, "deleting account must cascade-delete lease");

    // (b) Delete parent in `device_public_keys`
    let (ws_b, res_b, uid_b, dev_b) = (
        unique_id("ws"),
        unique_id("res"),
        unique_id("usr"),
        unique_id("dev"),
    );
    pg_seed_direct_parents(pool, &ws_b, &res_b, &uid_b, &dev_b, now).await;
    sqlx::query(
        "INSERT INTO document_edit_leases (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
         VALUES ($1, $2, $3, $4, 'tok_b', $5, $6)",
    )
    .bind(&ws_b).bind(&res_b).bind(&uid_b).bind(&dev_b).bind(now).bind(exp)
    .execute(pool).await.unwrap();
    sqlx::query("DELETE FROM device_public_keys WHERE device_id = $1")
        .bind(&dev_b)
        .execute(pool)
        .await
        .unwrap();
    let cnt_b: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM document_edit_leases WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(&ws_b)
    .bind(&res_b)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(cnt_b, 0, "deleting device key must cascade-delete lease");

    // (c) Delete parent in `opaque_resources`
    let (ws_c, res_c, uid_c, dev_c) = (
        unique_id("ws"),
        unique_id("res"),
        unique_id("usr"),
        unique_id("dev"),
    );
    pg_seed_direct_parents(pool, &ws_c, &res_c, &uid_c, &dev_c, now).await;
    sqlx::query(
        "INSERT INTO document_edit_leases (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
         VALUES ($1, $2, $3, $4, 'tok_c', $5, $6)",
    )
    .bind(&ws_c).bind(&res_c).bind(&uid_c).bind(&dev_c).bind(now).bind(exp)
    .execute(pool).await.unwrap();
    sqlx::query("DELETE FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2")
        .bind(&ws_c)
        .bind(&res_c)
        .execute(pool)
        .await
        .unwrap();
    let cnt_c: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM document_edit_leases WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(&ws_c)
    .bind(&res_c)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        cnt_c, 0,
        "deleting opaque_resource must cascade-delete lease"
    );

    guard.drop_schema().await;
}

// ---- F2: Shared Lease TTL Constants (veil-core) ----

/// `T1-F02-01`: `veil_core` TTL constants match exact contract (30 / 120 / 300).
#[test]
fn t1_f02_01_shared_ttl_constants_values() {
    assert_eq!(MIN_EDIT_LEASE_TTL_SECS, 30);
    assert_eq!(DEFAULT_EDIT_LEASE_TTL_SECS, 120);
    assert_eq!(MAX_EDIT_LEASE_TTL_SECS, 300);
}

/// `T1-F02-02`: `POST .../edit-lease` with `{}` uses default 120s TTL.
#[tokio::test]
async fn t1_f02_02_post_empty_json_object_uses_default_120s_ttl() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = unique_id("ws_alpha");
    let res = unique_id("res_doc_1");
    srv.seed_resource(&ws, &res).await;
    srv.grant_role(&ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv.post_lease(&alice, &ws, &res, Some(json!({}))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["acquired"], json!(true));
    let acq = parse_rfc3339(&body, "acquired_at");
    let exp = parse_rfc3339(&body, "expires_at");
    assert_eq!((exp - acq).num_seconds(), 120);
    srv.teardown().await;
}

/// `T1-F02-03`: `POST .../edit-lease` with `{"ttl_secs": 30}` returns exact 30s TTL.
#[tokio::test]
async fn t1_f02_03_post_min_ttl_30s() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = unique_id("ws_alpha");
    let res = unique_id("res_doc_1");
    srv.seed_resource(&ws, &res).await;
    srv.grant_role(&ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(&alice, &ws, &res, Some(json!({ "ttl_secs": 30 })))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["acquired"], json!(true));
    let acq = parse_rfc3339(&body, "acquired_at");
    let exp = parse_rfc3339(&body, "expires_at");
    assert_eq!((exp - acq).num_seconds(), 30);
    srv.teardown().await;
}

/// `T1-F02-04`: `POST .../edit-lease` with `{"ttl_secs": 300}` returns exact 300s TTL.
#[tokio::test]
async fn t1_f02_04_post_max_ttl_300s() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = unique_id("ws_alpha");
    let res = unique_id("res_doc_1");
    srv.seed_resource(&ws, &res).await;
    srv.grant_role(&ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(&alice, &ws, &res, Some(json!({ "ttl_secs": 300 })))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["acquired"], json!(true));
    let acq = parse_rfc3339(&body, "acquired_at");
    let exp = parse_rfc3339(&body, "expires_at");
    assert_eq!((exp - acq).num_seconds(), 300);
    srv.teardown().await;
}

/// `T1-F02-05`: `POST .../edit-lease` with `{"ttl_secs": 180}` returns exact 180s TTL across
/// both `InMemory` and Live Postgres 16 backends.
#[tokio::test]
async fn t1_f02_05_post_custom_180s_ttl_dual_backend_parity() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let ws = unique_id("ws_alpha");
        let res = unique_id("res_doc_1");
        srv.seed_resource(&ws, &res).await;
        srv.grant_role(&ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;

        let (st, body, _) = srv
            .post_lease(&alice, &ws, &res, Some(json!({ "ttl_secs": 180 })))
            .await;
        assert_eq!(st, StatusCode::OK, "backend={backend:?}: {body}");
        assert_eq!(body["acquired"], json!(true));
        let acq = parse_rfc3339(&body, "acquired_at");
        let exp = parse_rfc3339(&body, "expires_at");
        assert_eq!(
            (exp - acq).num_seconds(),
            180,
            "backend={backend:?} expected 180s TTL"
        );
        srv.teardown().await;
    }
}

// ---- F3: Postgres + InMemory Edit-Lease Store Parity & ADR-005 Locking ----

/// `T1-F03-01`: Run identical full lifecycle sequence across `InMemory` and Live Postgres 16 and
/// assert 100% behavioral parity on status codes, flags, and `lease_token` presence/absence.
#[tokio::test]
async fn t1_f03_01_dual_backend_full_lifecycle_parity() {
    let mut snapshots = Vec::new();
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        let res = "res_doc_1";
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        let (s1, b1, _) = srv
            .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
            .await;
        let (s2, b2, _) = srv.get_single_lease(&alice, ws, res).await;
        let (s3, b3, _) = srv.get_workspace_leases(&alice, ws, None).await;
        let (s4, b4, _) = srv
            .post_lease(&bob, ws, res, Some(json!({ "ttl_secs": 120 })))
            .await;
        srv.clock.advance_secs(30);
        let (s5, b5, _) = srv
            .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
            .await;
        let (s6, b6, _) = srv.delete_lease(&alice, ws, res, None, None).await;
        let (s7, b7, _) = srv.get_single_lease(&alice, ws, res).await;

        let summary = json!({
            "acquire": { "status": s1.as_u16(), "acquired": b1["acquired"], "is_self": b1["is_self"], "has_token": b1.get("lease_token").is_some() },
            "get_single": { "status": s2.as_u16(), "active": b2["active"], "is_self": b2["lease"]["is_self"], "has_token": b2.to_string().contains("lease_token") },
            "get_list": { "status": s3.as_u16(), "len": b3["leases"].as_array().map(Vec::len), "truncated": b3["truncated"], "has_token": b3.to_string().contains("lease_token") },
            "conflict": { "status": s4.as_u16(), "acquired": b4["acquired"], "is_self": b4["is_self"], "has_token": b4.get("lease_token").is_some() },
            "renew": { "status": s5.as_u16(), "acquired": b5["acquired"], "is_self": b5["is_self"], "same_token": b5["lease_token"] == b1["lease_token"] },
            "release": { "status": s6.as_u16(), "released": b6["released"], "forced": b6["forced"], "had_prev": b6.get("previous_holder_user_id").is_some() },
            "after_release": { "status": s7.as_u16(), "active": b7["active"], "has_lease": b7.get("lease").is_some() },
        });
        assert_eq!(
            summary,
            json!({
                "acquire": { "status": 200, "acquired": true, "is_self": true, "has_token": true },
                "get_single": { "status": 200, "active": true, "is_self": true, "has_token": false },
                "get_list": { "status": 200, "len": 1, "truncated": false, "has_token": false },
                "conflict": { "status": 200, "acquired": false, "is_self": false, "has_token": false },
                "renew": { "status": 200, "acquired": true, "is_self": true, "same_token": true },
                "release": { "status": 200, "released": true, "forced": false, "had_prev": true },
                "after_release": { "status": 200, "active": false, "has_lease": false },
            }),
            "backend={backend:?} lifecycle mismatch"
        );
        snapshots.push(summary);
        srv.teardown().await;
    }
    if snapshots.len() == 2 {
        assert_eq!(
            snapshots[0], snapshots[1],
            "InMemory vs Postgres parity drift"
        );
    }
}

/// `T1-F03-02`: Self-renewal extends `expires_at` relative to `now` (`T0 + 45 + 120 = T0 + 165`)
/// across both backends while keeping `lease_token` present.
#[tokio::test]
async fn t1_f03_02_self_renewal_extends_expiry_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let ws = unique_id("ws_alpha");
        let res = unique_id("res_doc_1");
        srv.seed_resource(&ws, &res).await;
        srv.grant_role(&ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;

        let t0 = srv.clock.now();
        let (st1, b1, _) = srv
            .post_lease(&alice, &ws, &res, Some(json!({ "ttl_secs": 120 })))
            .await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(
            parse_rfc3339(&b1, "expires_at"),
            t0 + TimeDelta::seconds(120)
        );

        srv.clock.advance_secs(45);
        let (st2, b2, _) = srv
            .post_lease(&alice, &ws, &res, Some(json!({ "ttl_secs": 120 })))
            .await;
        assert_eq!(st2, StatusCode::OK, "backend={backend:?}: {b2}");
        assert_eq!(b2["acquired"], json!(true));
        assert_eq!(b2["is_self"], json!(true));
        assert_eq!(
            parse_rfc3339(&b2, "expires_at"),
            t0 + TimeDelta::seconds(165)
        );
        assert!(b2["lease_token"].as_str().is_some_and(|s| !s.is_empty()));
        srv.teardown().await;
    }
}

/// `T1-F03-03`: Expired lease (`ttl_secs: 30`, clock advanced `35s`) allows atomic takeover by
/// `bob` with a fresh `lease_token` and `acquired_at == T0 + 35s` on both backends.
#[tokio::test]
async fn t1_f03_03_expired_lease_atomic_takeover_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = unique_id("ws_alpha");
        let res = unique_id("res_doc_1");
        srv.seed_resource(&ws, &res).await;
        srv.grant_role(&ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(&ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        let t0 = srv.clock.now();
        let (_, b1, _) = srv
            .post_lease(&alice, &ws, &res, Some(json!({ "ttl_secs": 30 })))
            .await;
        let alice_tok = b1["lease_token"].as_str().unwrap().to_owned();

        srv.clock.advance_secs(35);
        let (st2, b2, _) = srv
            .post_lease(&bob, &ws, &res, Some(json!({ "ttl_secs": 120 })))
            .await;
        assert_eq!(st2, StatusCode::OK, "backend={backend:?}: {b2}");
        assert_eq!(b2["acquired"], json!(true));
        assert_eq!(b2["holder_user_id"], json!(bob.user_id));
        assert_eq!(b2["is_self"], json!(true));
        let bob_tok = b2["lease_token"].as_str().unwrap();
        assert_ne!(bob_tok, alice_tok);
        assert_eq!(
            parse_rfc3339(&b2, "acquired_at"),
            t0 + TimeDelta::seconds(35)
        );
        srv.teardown().await;
    }
}

/// `T1-F03-04`: Acquire, release, and re-acquire 5 consecutive times produces 5 pairwise distinct,
/// high-entropy opaque `lease_token` strings containing none of workspace/resource/user IDs.
#[tokio::test]
async fn t1_f03_04_lease_token_distinct_high_entropy_and_opaque() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha_entropy";
    let res = "res_doc_1_entropy";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let mut tokens = BTreeSet::new();
    for _ in 0..5 {
        let (st, body, _) = srv.post_lease(&alice, ws, res, None).await;
        assert_eq!(st, StatusCode::OK);
        let tok = body["lease_token"].as_str().unwrap().to_owned();
        assert!(tok.len() >= 16, "lease_token must be high-entropy: `{tok}`");
        assert!(!tok.contains(ws));
        assert!(!tok.contains(res));
        assert!(!tok.contains(&alice.user_id));
        assert!(
            tokens.insert(tok),
            "duplicate lease_token across acquisitions"
        );

        let (dst, dbody, _) = srv.delete_lease(&alice, ws, res, None, None).await;
        assert_eq!(dst, StatusCode::OK);
        assert_eq!(dbody["released"], json!(true));
    }
    assert_eq!(tokens.len(), 5);
    srv.teardown().await;
}

/// `T1-F03-05`: Cross-workspace and cross-resource isolation when releasing one lease.
#[tokio::test]
async fn t1_f03_05_cross_workspace_and_resource_isolation() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws_a = "ws_alpha";
    let ws_b = "ws_beta";
    srv.seed_resource(ws_a, "res_doc_1").await;
    srv.seed_resource(ws_a, "res_doc_2").await;
    srv.seed_resource(ws_b, "res_doc_b1").await;
    srv.grant_role(ws_a, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws_b, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws_a, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws_a, "res_doc_1", None).await.1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&alice, ws_b, "res_doc_b1", None).await.1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&bob, ws_a, "res_doc_2", None).await.1["acquired"],
        json!(true)
    );

    let (st, del, _) = srv
        .delete_lease(&alice, ws_a, "res_doc_1", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del["released"], json!(true));

    assert_eq!(
        srv.get_single_lease(&alice, ws_a, "res_doc_1").await.1["active"],
        json!(false)
    );
    let (_, b_doc2, _) = srv.get_single_lease(&bob, ws_a, "res_doc_2").await;
    assert_eq!(b_doc2["active"], json!(true));
    assert_eq!(b_doc2["lease"]["holder_user_id"], json!(bob.user_id));
    let (_, a_b1, _) = srv.get_single_lease(&alice, ws_b, "res_doc_b1").await;
    assert_eq!(a_b1["active"], json!(true));
    assert_eq!(a_b1["lease"]["holder_user_id"], json!(alice.user_id));
    srv.teardown().await;
}

// ---- F4: POST /v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease ----

/// `T1-F04-01`: Editor acquires unleased resource and receives complete `200 OK` JSON contract.
#[tokio::test]
async fn t1_f04_01_post_editor_acquires_unleased_resource() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["acquired"], json!(true));
    assert_eq!(body["workspace_id"], json!(ws));
    assert_eq!(body["resource_id"], json!(res));
    assert_eq!(body["holder_user_id"], json!(alice.user_id));
    assert_eq!(body["is_self"], json!(true));
    assert!(body["lease_token"].as_str().is_some_and(|t| !t.is_empty()));
    let acq = parse_rfc3339(&body, "acquired_at");
    let exp = parse_rfc3339(&body, "expires_at");
    assert!(exp > acq);
    srv.teardown().await;
}

/// `T1-F04-02`: Workspace `Owner` and `Admin` can acquire edit leases.
#[tokio::test]
async fn t1_f04_02_post_owner_and_admin_can_acquire() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let owner = srv
        .provision_actor(&unique_id("owner"), true, &unique_id("dev_o1"))
        .await;
    let admin = srv
        .provision_actor(&unique_id("admin"), false, &unique_id("dev_ad1"))
        .await;
    let ws = "ws_alpha";
    srv.seed_resource(ws, "res_doc_1").await;
    srv.seed_resource(ws, "res_doc_2").await;
    srv.grant_role(ws, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    srv.grant_role(ws, None, &admin.user_id, WorkspaceRole::Admin)
        .await;

    let (s1, b1, _) = srv.post_lease(&owner, ws, "res_doc_1", None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(b1["acquired"], json!(true));
    assert_eq!(b1["is_self"], json!(true));
    assert!(b1["lease_token"].as_str().is_some_and(|t| !t.is_empty()));

    let (s2, b2, _) = srv.post_lease(&admin, ws, "res_doc_2", None).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(b2["acquired"], json!(true));
    assert_eq!(b2["is_self"], json!(true));
    assert!(b2["lease_token"].as_str().is_some_and(|t| !t.is_empty()));
    srv.teardown().await;
}

/// `T1-F04-03`: Same holder renews active lease after 60s with `ttl_secs: 90` -> `T0 + 150s`.
#[tokio::test]
async fn t1_f04_03_post_same_holder_renews_with_new_ttl() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let t0 = srv.clock.now();
    let (_, b1, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
        .await;
    srv.clock.advance_secs(60);
    let (st2, b2, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 90 })))
        .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(b2["acquired"], json!(true));
    assert_eq!(b2["is_self"], json!(true));
    assert_eq!(b2["lease_token"], b1["lease_token"]);
    assert_eq!(
        parse_rfc3339(&b2, "expires_at"),
        t0 + TimeDelta::seconds(150)
    );
    srv.teardown().await;
}

/// `T1-F04-04`: Active conflict by another user returns advisory `200 OK` (`acquired: false`,
/// `is_self: false`, exact timestamps, NO `"lease_token"` key).
#[tokio::test]
async fn t1_f04_04_post_active_conflict_returns_advisory_200_without_token() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    let (_, b1, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
        .await;
    let (st2, b2, _) = srv
        .post_lease(&bob, ws, res, Some(json!({ "ttl_secs": 120 })))
        .await;
    assert_eq!(st2, StatusCode::OK, "{b2}");
    assert_eq!(b2["acquired"], json!(false));
    assert_eq!(b2["is_self"], json!(false));
    assert_eq!(b2["holder_user_id"], json!(alice.user_id));
    assert_eq!(b2["acquired_at"], b1["acquired_at"]);
    assert_eq!(b2["expires_at"], b1["expires_at"]);
    assert!(
        b2.get("lease_token").is_none(),
        "conflict response must omit lease_token: {b2}"
    );
    srv.teardown().await;
}

/// `T1-F04-05`: `POST .../edit-lease` with empty body (`Content-Length: 0`, no JSON bytes)
/// succeeds with default 120s TTL.
#[tokio::test]
async fn t1_f04_05_post_empty_body_defaults_to_120s() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv.post_lease(&alice, ws, res, None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["acquired"], json!(true));
    let acq = parse_rfc3339(&body, "acquired_at");
    let exp = parse_rfc3339(&body, "expires_at");
    assert_eq!((exp - acq).num_seconds(), 120);
    srv.teardown().await;
}

// ---- F5: DELETE /v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease ----

/// `T1-F05-01`: Self-release without query param releases caller's active lease.
#[tokio::test]
async fn t1_f05_01_delete_self_release_default_no_query() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );
    let (st, body, _) = srv.delete_lease(&alice, ws, res, None, None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["released"], json!(true));
    assert_eq!(body["forced"], json!(false));
    assert_eq!(body["workspace_id"], json!(ws));
    assert_eq!(body["resource_id"], json!(res));
    assert_eq!(body["previous_holder_user_id"], json!(alice.user_id));

    let (_, get_body, _) = srv.get_single_lease(&alice, ws, res).await;
    assert_eq!(get_body["active"], json!(false));
    srv.teardown().await;
}

/// `T1-F05-02`: Explicit `DELETE ...?force=false` with DPoP-bound query releases caller's lease.
#[tokio::test]
async fn t1_f05_02_delete_self_release_explicit_force_false() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );
    let (st, body, _) = srv
        .delete_lease(&alice, ws, res, Some("force=false"), None)
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["released"], json!(true));
    assert_eq!(body["forced"], json!(false));
    assert_eq!(body["previous_holder_user_id"], json!(alice.user_id));
    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(false)
    );
    srv.teardown().await;
}

/// `T1-F05-03`: Workspace `Owner` force-releases `alice`'s lease with TOTP step-up + DPoP-bound
/// `X-Veil-Step-Up`; `bob` acquires immediately afterward.
#[tokio::test]
async fn t1_f05_03_delete_owner_force_release_with_step_up() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let owner = srv
        .provision_actor(&unique_id("owner"), true, &unique_id("dev_o1"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );
    let step_up = srv.fresh_step_up(&owner).await;
    let (st, body, _) = srv
        .delete_lease(&owner, ws, res, Some("force=true"), Some(&step_up))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["released"], json!(true));
    assert_eq!(body["forced"], json!(true));
    assert_eq!(body["workspace_id"], json!(ws));
    assert_eq!(body["resource_id"], json!(res));
    assert_eq!(body["previous_holder_user_id"], json!(alice.user_id));

    let (bst, bbody, _) = srv.post_lease(&bob, ws, res, None).await;
    assert_eq!(bst, StatusCode::OK);
    assert_eq!(bbody["acquired"], json!(true));
    assert_eq!(bbody["holder_user_id"], json!(bob.user_id));
    srv.teardown().await;
}

/// `T1-F05-04`: Workspace `Admin` force-release emits opaque `edit_lease.force_release` audit
/// event and full unfiltered `GET /v1/admin/audit-log` passes `verify_audit_chain`.
#[tokio::test]
async fn t1_f05_04_delete_admin_force_release_emits_verified_audit_chain() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let global_admin = srv
        .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
        .await;
    let ws_admin = srv
        .provision_actor(&unique_id("wsadmin"), false, &unique_id("dev_wa"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &ws_admin.user_id, WorkspaceRole::Admin)
        .await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (_, acq_body, _) = srv.post_lease(&alice, ws, res, None).await;
    let alice_tok = acq_body["lease_token"].as_str().unwrap().to_owned();

    let step_up = srv.fresh_step_up(&ws_admin).await;
    let (st, body, _) = srv
        .delete_lease(&ws_admin, ws, res, Some("force=true"), Some(&step_up))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["released"], json!(true));
    assert_eq!(body["forced"], json!(true));
    assert_eq!(body["previous_holder_user_id"], json!(alice.user_id));

    let entries = srv.fetch_and_verify_audit_log(&global_admin).await;
    let force_entry = entries
        .iter()
        .find(|e| e.action == "edit_lease.force_release")
        .expect("expected edit_lease.force_release audit entry");
    assert_eq!(force_entry.workspace_id.as_deref(), Some(ws));
    assert_eq!(force_entry.resource_id.as_deref(), Some(res));
    assert_eq!(force_entry.actor_user_id, ws_admin.user_id);
    assert_eq!(
        force_entry.actor_device_id.as_deref(),
        Some(ws_admin.device.device_id.as_str())
    );
    assert_eq!(
        force_entry.metadata_json["previous_holder_user_id"],
        json!(alice.user_id)
    );
    let serialized = serde_json::to_string(force_entry).unwrap();
    assert!(
        !serialized.contains(&alice_tok),
        "audit must never contain lease_token"
    );
    assert!(!serialized.contains("lease_token"));
    assert_zero_knowledge_sentinels_absent(&serialized, "T1-F05-04 audit entry");
    srv.teardown().await;
}

/// `T1-F05-05`: `DELETE .../edit-lease` is idempotent (`200 OK { released: false, forced: false }`)
/// when no lease exists AND when an existing lease has already expired.
#[tokio::test]
async fn t1_f05_05_delete_idempotent_when_no_active_or_expired_lease() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    // Case 1: No lease ever acquired
    let (st1, b1, _) = srv.delete_lease(&alice, ws, res, None, None).await;
    assert_eq!(st1, StatusCode::OK, "{b1}");
    assert_eq!(b1["released"], json!(false));
    assert_eq!(b1["forced"], json!(false));
    assert!(b1.get("previous_holder_user_id").is_none_or(Value::is_null));

    // Case 2: Acquire 30s lease, expire via TestClock, then DELETE
    assert_eq!(
        srv.post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 30 })))
            .await
            .1["acquired"],
        json!(true)
    );
    srv.clock.advance_secs(35);
    let (st2, b2, _) = srv.delete_lease(&alice, ws, res, None, None).await;
    assert_eq!(st2, StatusCode::OK, "{b2}");
    assert_eq!(b2["released"], json!(false));
    assert_eq!(b2["forced"], json!(false));
    assert!(b2.get("previous_holder_user_id").is_none_or(Value::is_null));
    srv.teardown().await;
}

// ---- F6: GET .../resources/{resource_id}/edit-lease & GET .../edit-leases ----

/// `T1-F06-01`: Single `GET` on unleased resource returns `200 OK { active: false }` with `lease` omitted/null.
#[tokio::test]
async fn t1_f06_01_get_single_inactive_lease() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv.get_single_lease(&alice, ws, res).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["workspace_id"], json!(ws));
    assert_eq!(body["resource_id"], json!(res));
    assert_eq!(body["active"], json!(false));
    assert!(body.get("lease").is_none_or(Value::is_null));
    srv.teardown().await;
}

/// `T1-F06-02`: Single `GET` by active holder returns `active: true, is_self: true` and omits `lease_token`.
#[tokio::test]
async fn t1_f06_02_get_single_active_self_omits_lease_token() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (_, acq, _) = srv.post_lease(&alice, ws, res, None).await;
    let tok = acq["lease_token"].as_str().unwrap();

    let (st, body, _) = srv.get_single_lease(&alice, ws, res).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["active"], json!(true));
    assert_eq!(body["lease"]["resource_id"], json!(res));
    assert_eq!(body["lease"]["holder_user_id"], json!(alice.user_id));
    assert_eq!(body["lease"]["is_self"], json!(true));
    let raw = body.to_string();
    assert!(!raw.contains("lease_token"));
    assert!(!raw.contains(tok));
    assert!(!raw.contains("holder_device_id"));
    srv.teardown().await;
}

/// `T1-F06-03`: Workspace `Viewer` calls single `GET` and sees `active: true, is_self: false`, no `lease_token`.
#[tokio::test]
async fn t1_f06_03_get_single_active_viewer_sees_non_self_no_token() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let viewer = srv
        .provision_actor(&unique_id("viewer"), false, &unique_id("dev_v1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &viewer.user_id, WorkspaceRole::Viewer)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );
    let (st, body, _) = srv.get_single_lease(&viewer, ws, res).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["active"], json!(true));
    assert_eq!(body["lease"]["holder_user_id"], json!(alice.user_id));
    assert_eq!(body["lease"]["is_self"], json!(false));
    assert!(!body.to_string().contains("lease_token"));
    srv.teardown().await;
}

/// `T1-F06-04`: Workspace list `GET /v1/workspaces/ws_alpha/edit-leases` returns active leases
/// sorted by `resource_id ASC`, accurate `is_self`, `truncated: false`, zero `lease_token`.
#[tokio::test]
async fn t1_f06_04_get_workspace_list_active_leases_sorted_and_opaque() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    srv.seed_resource(ws, "res_doc_1").await;
    srv.seed_resource(ws, "res_doc_2").await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&bob, ws, "res_doc_2", None).await.1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&alice, ws, "res_doc_1", None).await.1["acquired"],
        json!(true)
    );

    let (st, body, _) = srv.get_workspace_leases(&alice, ws, None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["workspace_id"], json!(ws));
    assert_eq!(body["truncated"], json!(false));
    let leases = body["leases"].as_array().unwrap();
    assert_eq!(leases.len(), 2);
    assert_eq!(leases[0]["resource_id"], json!("res_doc_1"));
    assert_eq!(leases[0]["holder_user_id"], json!(alice.user_id));
    assert_eq!(leases[0]["is_self"], json!(true));
    assert_eq!(leases[1]["resource_id"], json!("res_doc_2"));
    assert_eq!(leases[1]["holder_user_id"], json!(bob.user_id));
    assert_eq!(leases[1]["is_self"], json!(false));
    assert!(!body.to_string().contains("lease_token"));
    srv.teardown().await;
}

/// `T1-F06-05`: Both `GET` endpoints exclude expired leases at `now >= expires_at`.
#[tokio::test]
async fn t1_f06_05_get_endpoints_filter_expired_leases() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    srv.seed_resource(ws, "res_doc_1").await;
    srv.seed_resource(ws, "res_doc_2").await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, "res_doc_1", Some(json!({ "ttl_secs": 30 })))
            .await
            .1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&bob, ws, "res_doc_2", Some(json!({ "ttl_secs": 120 })))
            .await
            .1["acquired"],
        json!(true)
    );

    srv.clock.advance_secs(30);

    let (_, single_doc1, _) = srv.get_single_lease(&bob, ws, "res_doc_1").await;
    assert_eq!(single_doc1["active"], json!(false));

    let (_, list_body, _) = srv.get_workspace_leases(&bob, ws, None).await;
    let leases = list_body["leases"].as_array().unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0]["resource_id"], json!("res_doc_2"));
    srv.teardown().await;
}

// ---- F7: Automatic Cascade Lease Release (All 8+ Sites) ----

/// `T1-F07-01`: `POST /v1/auth/logout` cascades lease release on both `InMemory` and Live Postgres 16.
#[tokio::test]
async fn t1_f07_01_cascade_release_on_http_logout_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        let res = "res_doc_1";
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        assert_eq!(
            srv.post_lease(&alice, ws, res, None).await.1["acquired"],
            json!(true)
        );

        let logout_resp = srv
            .client
            .post(srv.url("/v1/auth/logout"))
            .bearer_auth(&alice.access_token)
            .json(&json!({ "refresh_token": alice.refresh_token }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            logout_resp.status(),
            StatusCode::NO_CONTENT,
            "backend={backend:?}"
        );

        let (_, list_body, _) = srv.get_workspace_leases(&bob, ws, None).await;
        assert_eq!(list_body["leases"].as_array().unwrap().len(), 0);
        let (st, acq, _) = srv.post_lease(&bob, ws, res, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(acq["acquired"], json!(true));
        assert_eq!(acq["holder_user_id"], json!(bob.user_id));
        srv.teardown().await;
    }
}

/// `T1-F07-02`: `POST /v1/devices/{device_id}/revoke` cascades lease release on both backends.
#[tokio::test]
async fn t1_f07_02_cascade_release_on_device_revocation_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        let res = "res_doc_1";
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        assert_eq!(
            srv.post_lease(&alice, ws, res, None).await.1["acquired"],
            json!(true)
        );

        let step_up = srv.fresh_step_up(&alice).await;
        let revoke_path = format!("/v1/devices/{}/revoke", alice.device.device_id);
        let (rst, rbody, _) = srv
            .dpop_request(
                Method::POST,
                &revoke_path,
                &alice,
                Some(&step_up),
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(rst, StatusCode::OK, "backend={backend:?}: {rbody}");

        let (_, single, _) = srv.get_single_lease(&bob, ws, res).await;
        assert_eq!(single["active"], json!(false), "backend={backend:?}");
        srv.teardown().await;
    }
}

/// `T1-F07-03`: Member removal via `POST /v1/policies/{ws}/roles/revoke` atomically releases
/// `alice`'s lease on both `InMemory` and Live Postgres 16.
#[tokio::test]
async fn t1_f07_03_cascade_release_on_member_role_revocation_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let owner = srv
            .provision_actor(&unique_id("owner"), true, &unique_id("dev_o1"))
            .await;
        let alice = srv
            .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
            .await;
        let ws = "ws_alpha";
        let res = "res_doc_1";
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &owner.user_id, WorkspaceRole::Owner)
            .await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;

        assert_eq!(
            srv.post_lease(&alice, ws, res, None).await.1["acquired"],
            json!(true)
        );

        let step_up = srv.fresh_step_up(&owner).await;
        let revoke_path = format!("/v1/policies/{ws}/roles/revoke");
        let payload = serde_json::to_vec(&json!({ "user_id": alice.user_id })).unwrap();
        let (rst, rbody, _) = srv
            .dpop_request(
                Method::POST,
                &revoke_path,
                &owner,
                Some(&step_up),
                payload,
                Some("application/json"),
            )
            .await;
        assert_eq!(rst, StatusCode::OK, "backend={backend:?}: {rbody}");

        let (_, single, _) = srv.get_single_lease(&owner, ws, res).await;
        assert_eq!(single["active"], json!(false), "backend={backend:?}");
        srv.teardown().await;
    }
}

/// `T1-F07-04`: Suspending (`set_account_status`) AND revoking (`revoke_account_and_all_keys`) an
/// account atomically deletes all of its leases across multiple workspaces on both backends.
#[tokio::test]
async fn t1_f07_04_cascade_release_on_account_suspend_and_revoke_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let gadmin = srv
            .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
            .await;
        let alice_susp = srv
            .provision_actor(&unique_id("alice_s"), false, &unique_id("dev_as"))
            .await;
        let alice_rev = srv
            .provision_actor(&unique_id("alice_r"), false, &unique_id("dev_ar"))
            .await;
        let ws_a = "ws_alpha";
        let ws_b = "ws_beta";
        srv.seed_resource(ws_a, "res_s1").await;
        srv.seed_resource(ws_b, "res_s2").await;
        srv.seed_resource(ws_a, "res_r1").await;
        srv.seed_resource(ws_b, "res_r2").await;
        for uid in [&gadmin.user_id, &alice_susp.user_id, &alice_rev.user_id] {
            srv.grant_role(ws_a, None, uid, WorkspaceRole::Editor).await;
            srv.grant_role(ws_b, None, uid, WorkspaceRole::Editor).await;
        }

        // Case A: Suspend account
        assert_eq!(
            srv.post_lease(&alice_susp, ws_a, "res_s1", None).await.1["acquired"],
            json!(true)
        );
        assert_eq!(
            srv.post_lease(&alice_susp, ws_b, "res_s2", None).await.1["acquired"],
            json!(true)
        );
        let su1 = srv.fresh_step_up(&gadmin).await;
        let (st_s, bs, _) = srv
            .dpop_request(
                Method::POST,
                &format!("/v1/admin/accounts/{}/suspend", alice_susp.user_id),
                &gadmin,
                Some(&su1),
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st_s, StatusCode::OK, "backend={backend:?}: {bs}");
        assert_eq!(
            srv.get_single_lease(&gadmin, ws_a, "res_s1").await.1["active"],
            json!(false)
        );
        assert_eq!(
            srv.get_single_lease(&gadmin, ws_b, "res_s2").await.1["active"],
            json!(false)
        );

        // Case B: Revoke account and all keys
        assert_eq!(
            srv.post_lease(&alice_rev, ws_a, "res_r1", None).await.1["acquired"],
            json!(true)
        );
        assert_eq!(
            srv.post_lease(&alice_rev, ws_b, "res_r2", None).await.1["acquired"],
            json!(true)
        );
        let su2 = srv.fresh_step_up(&gadmin).await;
        let (st_r, br, _) = srv
            .dpop_request(
                Method::POST,
                &format!("/v1/admin/accounts/{}/revoke", alice_rev.user_id),
                &gadmin,
                Some(&su2),
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st_r, StatusCode::OK, "backend={backend:?}: {br}");
        assert_eq!(
            srv.get_single_lease(&gadmin, ws_a, "res_r1").await.1["active"],
            json!(false)
        );
        assert_eq!(
            srv.get_single_lease(&gadmin, ws_b, "res_r2").await.1["active"],
            json!(false)
        );

        srv.teardown().await;
    }
}

/// `T1-F07-05`: `append_workspace_authority_statement` removing `alice` (case A) AND downgrading
/// `alice` from `Editor` to `Viewer` (case B) both atomically delete `alice`'s lease.
#[tokio::test]
async fn t1_f07_05_cascade_release_on_workspace_authority_removal_and_viewer_downgrade() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let owner = srv
            .provision_actor(&unique_id("owner"), true, &unique_id("dev_o1"))
            .await;
        let alice = srv
            .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
            .await;
        let ws_remove = unique_id("ws_rem");
        let ws_down = unique_id("ws_down");
        srv.seed_resource(&ws_remove, "res_doc_1").await;
        srv.seed_resource(&ws_down, "res_doc_1").await;
        srv.grant_role(&ws_remove, None, &owner.user_id, WorkspaceRole::Owner)
            .await;
        srv.grant_role(&ws_down, None, &owner.user_id, WorkspaceRole::Owner)
            .await;

        let now = srv.clock.now();
        let owner_rsk = gen_ed25519();
        let alice_rsk = gen_ed25519();
        let (or_req, _) = make_register_root_req(&owner.user_id, &owner_rsk, &[&owner.device], now);
        srv.key_vault
            .register_account_root_identity(or_req)
            .await
            .unwrap();
        let (ar_req, _) = make_register_root_req(&alice.user_id, &alice_rsk, &[&alice.device], now);
        srv.key_vault
            .register_account_root_identity(ar_req)
            .await
            .unwrap();

        // Case A: Removal
        let (g1, h1) = make_append_authority_req(
            &ws_remove,
            1,
            [0u8; 32],
            &owner.user_id,
            &owner_rsk,
            &[
                (&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk),
                (&alice.user_id, WorkspaceAuthorityRole::Editor, &alice_rsk),
            ],
            now,
        );
        srv.policy_store
            .append_workspace_authority_statement(g1)
            .await
            .unwrap();
        assert_eq!(
            srv.post_lease(&alice, &ws_remove, "res_doc_1", None)
                .await
                .1["acquired"],
            json!(true)
        );
        let (g2, _) = make_append_authority_req(
            &ws_remove,
            2,
            h1,
            &owner.user_id,
            &owner_rsk,
            &[(&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk)],
            now,
        );
        srv.policy_store
            .append_workspace_authority_statement(g2)
            .await
            .unwrap();
        assert_eq!(
            srv.get_single_lease(&owner, &ws_remove, "res_doc_1")
                .await
                .1["active"],
            json!(false),
            "backend={backend:?} case A removal must release lease"
        );

        // Case B: Editor -> Viewer downgrade
        let (d1, dh1) = make_append_authority_req(
            &ws_down,
            1,
            [0u8; 32],
            &owner.user_id,
            &owner_rsk,
            &[
                (&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk),
                (&alice.user_id, WorkspaceAuthorityRole::Editor, &alice_rsk),
            ],
            now,
        );
        srv.policy_store
            .append_workspace_authority_statement(d1)
            .await
            .unwrap();
        assert_eq!(
            srv.post_lease(&alice, &ws_down, "res_doc_1", None).await.1["acquired"],
            json!(true)
        );
        let (d2, _) = make_append_authority_req(
            &ws_down,
            2,
            dh1,
            &owner.user_id,
            &owner_rsk,
            &[
                (&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk),
                (&alice.user_id, WorkspaceAuthorityRole::Viewer, &alice_rsk),
            ],
            now,
        );
        srv.policy_store
            .append_workspace_authority_statement(d2)
            .await
            .unwrap();
        assert_eq!(
            srv.get_single_lease(&owner, &ws_down, "res_doc_1").await.1["active"],
            json!(false),
            "backend={backend:?} case B Viewer downgrade must release lease"
        );

        srv.teardown().await;
    }
}

// ---- F8: Opportunistic Pruning, Rate Limiting & OpenAPI 3.1.0 Sync ----

/// `T1-F08-01`: `API_ROUTES.len() == 55` and includes all 4 edit-lease route tuples.
#[test]
fn t1_f08_01_api_routes_manifest_contains_53_routes_and_all_4_lease_routes() {
    assert_eq!(
        API_ROUTES.len(),
        55,
        "expected exact 55 registered API routes"
    );
    for expected in [
        (
            "POST",
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease",
        ),
        (
            "DELETE",
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease",
        ),
        (
            "GET",
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease",
        ),
        ("GET", "/v1/workspaces/{workspace_id}/edit-leases"),
    ] {
        assert!(
            API_ROUTES.contains(&expected),
            "API_ROUTES missing expected edit-lease route {expected:?}"
        );
    }
}

/// `T1-F08-02`: `docs/openapi/veil-server-v1.json` is valid `OpenAPI` `3.1.0`, matches all 55
/// `API_ROUTES` 1:1, documents `force`/`limit` and `400`/`401`/`403`/`404` responses, and contains
/// strictly opaque schemas with zero filename/path fields.
#[test]
fn t1_f08_02_openapi_3_1_0_exact_sync_with_api_routes_and_opaque_schemas() {
    let spec_path = workspace_root().join("docs/openapi/veil-server-v1.json");
    let raw = std::fs::read_to_string(&spec_path).expect("read OpenAPI spec");
    let doc: Value = serde_json::from_str(&raw).expect("parse OpenAPI JSON");
    assert_eq!(doc["openapi"], json!("3.1.0"));

    let mut openapi_ops = BTreeSet::new();
    for (path, methods_obj) in doc["paths"].as_object().unwrap() {
        for (method, _) in methods_obj.as_object().unwrap() {
            let m = method.to_ascii_uppercase();
            if matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
                openapi_ops.insert((m, path.clone()));
            }
        }
    }
    let manifest_ops: BTreeSet<(String, String)> = API_ROUTES
        .iter()
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
    assert_eq!(openapi_ops.len(), 55);
    assert_eq!(
        openapi_ops, manifest_ops,
        "OpenAPI paths/methods out of sync with API_ROUTES"
    );

    let single_path = "/v1/workspaces/{workspace_id}/resources/{resource_id}/edit-lease";
    let list_path = "/v1/workspaces/{workspace_id}/edit-leases";
    let del_op = &doc["paths"][single_path]["delete"];
    let del_params = del_op["parameters"].as_array().unwrap();
    assert!(
        del_params
            .iter()
            .any(|p| p["name"] == json!("force") && p["in"] == json!("query"))
    );
    for code in ["200", "400", "401", "403", "404"] {
        assert!(
            del_op["responses"].get(code).is_some(),
            "DELETE missing response {code}"
        );
        assert!(
            doc["paths"][single_path]["post"]["responses"]
                .get(code)
                .is_some(),
            "POST missing response {code}"
        );
        assert!(
            doc["paths"][single_path]["get"]["responses"]
                .get(code)
                .is_some(),
            "GET single missing response {code}"
        );
    }

    let list_op = &doc["paths"][list_path]["get"];
    let list_params = list_op["parameters"].as_array().unwrap();
    assert!(
        list_params
            .iter()
            .any(|p| p["name"] == json!("limit") && p["in"] == json!("query"))
    );
    for code in ["200", "400", "401", "403"] {
        assert!(
            list_op["responses"].get(code).is_some(),
            "GET list missing response {code}"
        );
    }

    for schema_name in [
        "AcquireEditLeaseRequest",
        "DocumentEditLeaseResponse",
        "ReleaseEditLeaseResponse",
        "WorkspaceEditLeaseEntry",
        "GetEditLeaseResponse",
        "WorkspaceEditLeasesResponse",
    ] {
        let props = doc["components"]["schemas"][schema_name]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("missing schema `{schema_name}` properties"));
        for forbidden in [
            "filename",
            "file_name",
            "path",
            "virtual_path",
            "title",
            "plaintext",
        ] {
            assert!(
                !props.contains_key(forbidden),
                "schema `{schema_name}` must not contain zero-knowledge forbidden field `{forbidden}`"
            );
        }
    }
}

/// `T1-F08-03`: Live Postgres 16 opportunistic pruning physically deletes 5 expired lease rows
/// while preserving 1 active lease row.
#[tokio::test]
async fn t1_f08_03_postgres_opportunistic_pruning_deletes_expired_preserves_active() {
    if maybe_pg_database_url().is_none() {
        return;
    }
    let srv = Story194Server::spawn(LeaseTestBackend::Postgres).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    for i in 0..5 {
        let res = format!("res_exp_{i}");
        srv.seed_resource(ws, &res).await;
        assert_eq!(
            srv.post_lease(&alice, ws, &res, Some(json!({ "ttl_secs": 30 })))
                .await
                .1["acquired"],
            json!(true)
        );
    }
    srv.seed_resource(ws, "res_active").await;
    assert_eq!(
        srv.post_lease(&alice, ws, "res_active", Some(json!({ "ttl_secs": 300 })))
            .await
            .1["acquired"],
        json!(true)
    );

    // Advance past 30s TTL AND past 10s opportunistic prune throttle interval
    srv.clock.advance_secs(45);
    let (st, list_body, _) = srv.get_workspace_leases(&alice, ws, None).await;
    assert_eq!(st, StatusCode::OK, "{list_body}");
    assert_eq!(list_body["leases"].as_array().unwrap().len(), 1);

    let now = srv.clock.now();
    let expired_remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM document_edit_leases WHERE expires_at <= $1")
            .bind(now)
            .fetch_one(srv.pg_pool().unwrap())
            .await
            .unwrap();
    let active_remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM document_edit_leases WHERE expires_at > $1")
            .bind(now)
            .fetch_one(srv.pg_pool().unwrap())
            .await
            .unwrap();
    assert_eq!(
        expired_remaining, 0,
        "expired rows must be physically pruned"
    );
    assert_eq!(active_remaining, 1, "active row must remain intact");
    srv.teardown().await;
}

/// `T1-F08-04`: Normal interactive sequence of 10 edit-lease operations succeeds with zero false
/// positive `429` throttling.
#[tokio::test]
async fn t1_f08_04_normal_interactive_sequence_not_falsely_rate_limited() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    for _ in 0..4 {
        let (s, _, _) = srv
            .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
            .await;
        assert_eq!(s, StatusCode::OK);
        let (s2, _, _) = srv.get_workspace_leases(&alice, ws, None).await;
        assert_eq!(s2, StatusCode::OK);
    }
    let (s9, _, _) = srv.get_single_lease(&alice, ws, res).await;
    assert_eq!(s9, StatusCode::OK);
    let (s10, _, _) = srv.delete_lease(&alice, ws, res, None, None).await;
    assert_eq!(s10, StatusCode::OK);
    srv.teardown().await;
}

/// `T1-F08-05`: Full acquire, list, and admin force-release flow contains zero zero-knowledge
/// sentinel strings across HTTP responses, Postgres `document_edit_leases` rows, and audit logs.
#[tokio::test]
async fn t1_f08_05_zero_knowledge_sentinels_absent_across_http_db_and_audit() {
    // Client-side local metadata (ZK_SENTINEL_FILENAME, ZK_SENTINEL_PATH, ZK_SENTINEL_PLAINTEXT)
    // is never transmitted to the server; assert_zero_knowledge_sentinels_absent verifies zero leakage.

    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let gadmin = srv
            .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
            .await;
        let alice = srv
            .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
            .await;
        let ws = "ws_alpha";
        let res = "res_doc_1";
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &gadmin.user_id, WorkspaceRole::Admin)
            .await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;

        let (_, b_post, _) = srv.post_lease(&alice, ws, res, None).await;
        let (_, b_list, _) = srv.get_workspace_leases(&alice, ws, None).await;
        let (_, b_get, _) = srv.get_single_lease(&alice, ws, res).await;

        if let Some(pool) = srv.pg_pool() {
            let db_dump: Vec<String> = sqlx::query_scalar(
                "SELECT workspace_id || '|' || resource_id || '|' || holder_user_id || '|' || holder_device_id || '|' || lease_token \
                 FROM document_edit_leases",
            )
            .fetch_all(pool)
            .await
            .unwrap();
            assert_zero_knowledge_sentinels_absent(&db_dump.join("\n"), "PG document_edit_leases");
        }

        let su = srv.fresh_step_up(&gadmin).await;
        let (_, b_del, _) = srv
            .delete_lease(&gadmin, ws, res, Some("force=true"), Some(&su))
            .await;

        let entries = srv.fetch_and_verify_audit_log(&gadmin).await;
        let audit_json = serde_json::to_string(&entries).unwrap();
        let all_http = format!("{b_post}\n{b_list}\n{b_get}\n{b_del}");
        assert_zero_knowledge_sentinels_absent(&all_http, &format!("{backend:?} HTTP payloads"));
        assert_zero_knowledge_sentinels_absent(&audit_json, &format!("{backend:?} audit log"));
        srv.teardown().await;
    }
}

// ===========================================================================
// TIER 2 — Boundary & Corner Cases (40 Cases here; T2-F03-04 & 05 in pg_concurrency.rs)
// ===========================================================================

// ---- F1: Migration 0014 Boundaries ----

/// `T2-F01-01`: Running `migrate().await` a second time on an already migrated schema is
/// idempotent (`Ok(())`) and leaves an active lease row untouched.
#[tokio::test]
async fn t2_f01_01_migration_0014_idempotent_rerun_preserves_active_lease() {
    if maybe_pg_database_url().is_none() {
        return;
    }
    let srv = Story194Server::spawn(LeaseTestBackend::Postgres).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (_, b1, _) = srv.post_lease(&alice, ws, res, None).await;
    let orig_tok = b1["lease_token"].as_str().unwrap().to_owned();

    // Run migrate() a second time on the exact same schema
    let pg_store = PostgresIdentityStore::new(srv.pg_pool().unwrap().clone());
    pg_store
        .migrate()
        .await
        .expect("second migrate() must succeed idempotently");

    let db_tok: String = sqlx::query_scalar(
        "SELECT lease_token FROM document_edit_leases WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(ws)
    .bind(res)
    .fetch_one(srv.pg_pool().unwrap())
    .await
    .unwrap();
    assert_eq!(db_tok, orig_tok);
    srv.teardown().await;
}

/// `T2-F01-02`: Direct SQL `INSERT` with `expires_at = acquired_at` and `expires_at < acquired_at`
/// both fail closed with Postgres `CHECK` violation (`SQLSTATE 23514`).
#[tokio::test]
async fn t2_f01_02_migration_0014_check_constraint_expires_gt_acquired() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let guard = PgSchemaGuard::create(&db_url, 4).await;
    PostgresIdentityStore::new(guard.scoped_pool.clone())
        .migrate()
        .await
        .unwrap();
    let pool = &guard.scoped_pool;
    let now = Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap();
    pg_seed_direct_parents(pool, "ws_chk", "res_chk", "usr_chk", "dev_chk", now).await;

    for bad_exp in [now, now - TimeDelta::seconds(1)] {
        let err = sqlx::query(
            "INSERT INTO document_edit_leases (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
             VALUES ('ws_chk', 'res_chk', 'usr_chk', 'dev_chk', 'tok_chk', $1, $2)",
        )
        .bind(now)
        .bind(bad_exp)
        .execute(pool)
        .await
        .expect_err("CHECK constraint must reject expires_at <= acquired_at");
        let code = err
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .unwrap_or_default();
        assert_eq!(code, "23514", "expected SQLSTATE 23514, got {err}");
    }
    guard.drop_schema().await;
}

/// `T2-F01-03`: Direct SQL `INSERT` with `res_workspace_manifest` or `__workspace_manifest__`
/// fails closed with Postgres `CHECK` violation (`SQLSTATE 23514`).
#[tokio::test]
async fn t2_f01_03_migration_0014_check_constraint_rejects_manifest_ids() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let guard = PgSchemaGuard::create(&db_url, 4).await;
    PostgresIdentityStore::new(guard.scoped_pool.clone())
        .migrate()
        .await
        .unwrap();
    let pool = &guard.scoped_pool;
    let now = Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap();
    let exp = now + TimeDelta::seconds(120);

    for (idx, manifest_id) in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ]
    .into_iter()
    .enumerate()
    {
        // Use a distinct workspace per manifest ID (single-manifest-per-workspace unique index)
        // and seed parent opaque_resource so the CHECK constraint (23514), not FK (23503), fires.
        let ws_man = format!("ws_man_{idx}");
        pg_seed_direct_parents(pool, &ws_man, manifest_id, "usr_man", "dev_man", now).await;
        let err = sqlx::query(
            "INSERT INTO document_edit_leases (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
             VALUES ($1, $2, 'usr_man', 'dev_man', 'tok_man', $3, $4)",
        )
        .bind(&ws_man)
        .bind(manifest_id)
        .bind(now)
        .bind(exp)
        .execute(pool)
        .await
        .expect_err("CHECK constraint must reject manifest resource_id");
        let code = err
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .unwrap_or_default();
        assert_eq!(
            code, "23514",
            "expected SQLSTATE 23514 for `{manifest_id}`, got {err}"
        );
    }
    guard.drop_schema().await;
}

/// `T2-F01-04`: Raw SQL file `0014_document_edit_leases.sql` has ZERO `DO $$`, ZERO `$$`, and
/// every DDL statement is standalone idempotent (`IF NOT EXISTS`).
#[test]
fn t2_f01_04_migration_0014_raw_sql_no_dollar_quotes_idempotent_ddl() {
    let sql_path =
        workspace_root().join("crates/veil-server/migrations/0014_document_edit_leases.sql");
    let raw = std::fs::read_to_string(&sql_path).expect("read migration 0014 SQL");
    assert!(!raw.contains("DO $$"));
    assert!(!raw.contains("$$"));

    let stmts: Vec<String> = raw
        .split(';')
        .map(|s| {
            s.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with("--"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|s| !s.is_empty())
        .collect();
    assert_ne!(stmts.len(), 0);
    for stmt in &stmts {
        assert!(
            stmt.to_ascii_uppercase().contains("IF NOT EXISTS"),
            "non-idempotent DDL statement in 0014 migration: `{stmt}`"
        );
    }
}

/// `T2-F01-05`: Direct SQL `INSERT` with unknown `holder_user_id`, unknown `holder_device_id`,
/// or unknown `(workspace_id, resource_id)` all fail closed with `SQLSTATE 23503`.
#[tokio::test]
async fn t2_f01_05_migration_0014_foreign_keys_reject_unknown_parents() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let guard = PgSchemaGuard::create(&db_url, 4).await;
    PostgresIdentityStore::new(guard.scoped_pool.clone())
        .migrate()
        .await
        .unwrap();
    let pool = &guard.scoped_pool;
    let now = Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap();
    let exp = now + TimeDelta::seconds(120);
    pg_seed_direct_parents(pool, "ws_fk", "res_fk", "usr_fk", "dev_fk", now).await;

    let cases = [
        (
            "unknown holder_user_id",
            "ws_fk",
            "res_fk",
            "usr_missing",
            "dev_fk",
        ),
        (
            "unknown holder_device_id",
            "ws_fk",
            "res_fk",
            "usr_fk",
            "dev_missing",
        ),
        (
            "unknown opaque_resource",
            "ws_fk",
            "res_missing",
            "usr_fk",
            "dev_fk",
        ),
    ];
    for (label, ws, res, uid, dev) in cases {
        let err = sqlx::query(
            "INSERT INTO document_edit_leases (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
             VALUES ($1, $2, $3, $4, 'tok_fk', $5, $6)",
        )
        .bind(ws)
        .bind(res)
        .bind(uid)
        .bind(dev)
        .bind(now)
        .bind(exp)
        .execute(pool)
        .await
        .unwrap_err();
        let code = err
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .unwrap_or_default();
        assert_eq!(code, "23503", "{label}: expected SQLSTATE 23503, got {err}");
    }
    guard.drop_schema().await;
}

// ---- F2: TTL Constant Boundaries ----

/// `T2-F02-01`: `{"ttl_secs": 0}` fails closed with `400 INVALID_EDIT_LEASE_TTL`, no lease created.
#[tokio::test]
async fn t2_f02_01_ttl_zero_rejected_400() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 0 })))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], json!("INVALID_EDIT_LEASE_TTL"));
    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(false)
    );
    srv.teardown().await;
}

/// `T2-F02-02`: `{"ttl_secs": 29}` fails closed with `400 INVALID_EDIT_LEASE_TTL`.
#[tokio::test]
async fn t2_f02_02_ttl_29_below_min_rejected_400() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 29 })))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], json!("INVALID_EDIT_LEASE_TTL"));
    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(false)
    );
    srv.teardown().await;
}

/// `T2-F02-03`: `{"ttl_secs": 301}` fails closed with `400 INVALID_EDIT_LEASE_TTL`.
#[tokio::test]
async fn t2_f02_03_ttl_301_above_max_rejected_400() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 301 })))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], json!("INVALID_EDIT_LEASE_TTL"));
    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(false)
    );
    srv.teardown().await;
}

/// `T2-F02-04`: `{"ttl_secs": u64::MAX}` fails closed with `400 INVALID_EDIT_LEASE_TTL`, zero overflow.
#[tokio::test]
async fn t2_f02_04_ttl_u64_max_rejected_400_no_overflow() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": u64::MAX })))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], json!("INVALID_EDIT_LEASE_TTL"));
    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(false)
    );
    srv.teardown().await;
}

/// `T2-F02-05`: Malformed `ttl_secs` types (`-1`, `60.5`, `"120"`) fail closed (`400`), while
/// `{"ttl_secs": null}` defaults cleanly to `120s` with zero `500` errors.
#[tokio::test]
async fn t2_f02_05_ttl_malformed_types_and_null_handling() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    for raw in [
        r#"{"ttl_secs": -1}"#,
        r#"{"ttl_secs": 60.5}"#,
        r#"{"ttl_secs": "120"}"#,
    ] {
        let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
        let (st, body, _) = srv
            .dpop_request(
                Method::POST,
                &path,
                &alice,
                None,
                raw.as_bytes().to_vec(),
                Some("application/json"),
            )
            .await;
        assert!(
            matches!(
                st,
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "expected 400/422 for `{raw}`, got {st}: {body}"
        );
    }

    let (st_null, body_null, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": null })))
        .await;
    assert_eq!(st_null, StatusCode::OK, "{body_null}");
    let acq = parse_rfc3339(&body_null, "acquired_at");
    let exp = parse_rfc3339(&body_null, "expires_at");
    assert_eq!((exp - acq).num_seconds(), 120);
    srv.teardown().await;
}

// ---- F3: Store Parity Boundaries (`T2-F03-04` and `T2-F03-05` in pg_concurrency.rs) ----

/// `T2-F03-01`: Exact expiry boundary (`expires_at == now`, `ttl_secs: 30` + advance `30s`) allows
/// atomic takeover by `bob` across both `InMemory` and Live Postgres 16.
#[tokio::test]
async fn t2_f03_01_exact_expiry_boundary_takeover_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        let res = "res_doc_1";
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        let (_, a_body, _) = srv
            .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 30 })))
            .await;
        let a_tok = a_body["lease_token"].as_str().unwrap().to_owned();

        srv.clock.advance_secs(30);
        let (st, b_body, _) = srv
            .post_lease(&bob, ws, res, Some(json!({ "ttl_secs": 120 })))
            .await;
        assert_eq!(st, StatusCode::OK, "backend={backend:?}: {b_body}");
        assert_eq!(b_body["acquired"], json!(true));
        assert_eq!(b_body["holder_user_id"], json!(bob.user_id));
        assert_eq!(b_body["is_self"], json!(true));
        assert_ne!(b_body["lease_token"].as_str().unwrap(), a_tok);
        srv.teardown().await;
    }
}

/// `T2-F03-02`: 1 second before expiry (`ttl_secs: 30`, advance `29s`, `expires_at == now + 1s`)
/// still returns active conflict (`acquired: false`, no `lease_token`) on both backends.
#[tokio::test]
async fn t2_f03_02_one_second_before_expiry_still_conflicts_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        let res = "res_doc_1";
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        assert_eq!(
            srv.post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 30 })))
                .await
                .1["acquired"],
            json!(true)
        );
        srv.clock.advance_secs(29);
        let (st, b_body, _) = srv.post_lease(&bob, ws, res, None).await;
        assert_eq!(st, StatusCode::OK, "backend={backend:?}: {b_body}");
        assert_eq!(b_body["acquired"], json!(false));
        assert_eq!(b_body["holder_user_id"], json!(alice.user_id));
        assert_eq!(b_body["is_self"], json!(false));
        assert!(b_body.get("lease_token").is_none());
        srv.teardown().await;
    }
}

/// `T2-F03-03`: Same user on a second enrolled device (`alice@dev_2`) receives advisory conflict
/// (`acquired: false, holder_user_id: alice, is_self: false`, no `lease_token`) on both backends.
#[tokio::test]
async fn t2_f03_03_same_user_second_device_conflicts_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice_d1 = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let alice_d2 = srv
            .enroll_second_device_for(&alice_d1, &unique_id("dev_a2"))
            .await;
        let ws = "ws_alpha";
        let res = "res_doc_1";
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &alice_d1.user_id, WorkspaceRole::Editor)
            .await;

        assert_eq!(
            srv.post_lease(&alice_d1, ws, res, None).await.1["acquired"],
            json!(true)
        );
        let (st, b2, _) = srv.post_lease(&alice_d2, ws, res, None).await;
        assert_eq!(st, StatusCode::OK, "backend={backend:?}: {b2}");
        assert_eq!(b2["acquired"], json!(false));
        assert_eq!(b2["holder_user_id"], json!(alice_d1.user_id));
        assert_eq!(b2["is_self"], json!(false));
        assert!(b2.get("lease_token").is_none());
        srv.teardown().await;
    }
}

// ---- F4: POST .../edit-lease Boundaries ----

/// `T2-F04-01`: Unknown JSON field (`"filename": "secret.docx"`) rejected via `deny_unknown_fields`.
#[tokio::test]
async fn t2_f04_01_post_unknown_json_field_rejected() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st, body, _) = srv
        .post_lease(
            &alice,
            ws,
            res,
            Some(json!({ "ttl_secs": 120, "filename": "secret.docx" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], json!("INVALID_REQUEST"));
    assert!(!body.to_string().contains("secret.docx"));
    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(false)
    );
    srv.teardown().await;
}

/// `T2-F04-02`: `POST` targeting `res_workspace_manifest` or `__workspace_manifest__` fails closed
/// with `400 RESERVED_MANIFEST_RESOURCE_ID`.
#[tokio::test]
async fn t2_f04_02_post_manifest_resource_ids_rejected() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    for manifest in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let (st, body, _) = srv.post_lease(&alice, ws, manifest, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "manifest={manifest}: {body}");
        assert_eq!(
            body["error"]["code"],
            json!("RESERVED_MANIFEST_RESOURCE_ID")
        );
    }
    srv.teardown().await;
}

/// `T2-F04-03`: `POST` targeting unknown `resource_id`, cross-workspace resource, or unknown
/// `workspace_id` fails closed (`404` / `403`).
#[tokio::test]
async fn t2_f04_03_post_missing_or_cross_workspace_resource_rejected() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    srv.seed_resource("ws_beta", "res_doc_b1").await;
    srv.grant_role("ws_alpha", None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role("ws_beta", None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let (st_a, body_a, _) = srv
        .post_lease(&alice, "ws_alpha", "res_unknown", None)
        .await;
    assert_eq!(st_a, StatusCode::NOT_FOUND, "{body_a}");

    let (st_b, body_b, _) = srv.post_lease(&alice, "ws_alpha", "res_doc_b1", None).await;
    assert_eq!(st_b, StatusCode::NOT_FOUND, "{body_b}");

    let (st_c, body_c, _) = srv
        .post_lease(&alice, "ws_nonexistent", "res_doc_1", None)
        .await;
    assert!(
        matches!(st_c, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "unknown workspace should fail 403/404, got {st_c}: {body_c}"
    );
    srv.teardown().await;
}

/// `T2-F04-04`: Workspace `Viewer` and non-member `outsider` both fail closed `403 Forbidden`.
#[tokio::test]
async fn t2_f04_04_post_viewer_and_outsider_forbidden() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let viewer = srv
        .provision_actor(&unique_id("viewer"), true, &unique_id("dev_v1"))
        .await;
    let outsider = srv
        .provision_actor(&unique_id("outsider"), false, &unique_id("dev_out"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &viewer.user_id, WorkspaceRole::Viewer)
        .await;

    let (st_v, body_v, _) = srv.post_lease(&viewer, ws, res, None).await;
    assert_eq!(st_v, StatusCode::FORBIDDEN, "{body_v}");
    assert_eq!(body_v["error"]["code"], json!("ROLE_INSUFFICIENT"));

    let (st_o, body_o, _) = srv.post_lease(&outsider, ws, res, None).await;
    assert_eq!(st_o, StatusCode::FORBIDDEN, "{body_o}");
    assert_eq!(body_o["error"]["code"], json!("NO_ROLE_ASSIGNMENT"));
    srv.teardown().await;
}

/// `T2-F04-05`: Missing `X-Veil-DPoP`, missing `X-Veil-Device-Id`, duplicate `X-Veil-DPoP`
/// (`HeaderMap::append`), and tampered `DPoP` signature all fail closed `401` (even when
/// `VEIL_REQUIRE_DEVICE_POP=false`).
#[tokio::test]
async fn t2_f04_05_post_dpop_missing_duplicate_and_tampered_rejected() {
    // Spawn with require_device_pop = false to prove edit-lease routes mandate DPoP unconditionally.
    let srv = Story194Server::spawn_with_options(LeaseTestBackend::InMemory, false, 120, 60).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");

    // (a) Missing X-Veil-DPoP
    let r_a = srv
        .client
        .post(srv.url(&path))
        .bearer_auth(&alice.access_token)
        .header(DEVICE_ID_HEADER, &alice.device.device_id)
        .send()
        .await
        .unwrap();
    assert_eq!(r_a.status(), StatusCode::UNAUTHORIZED);
    let b_a: Value = r_a.json().await.unwrap();
    assert_eq!(b_a["error"]["code"], json!("DPOP_PROOF_MISSING"));

    // (b) Missing X-Veil-Device-Id
    let dpop_valid = alice.device.sign_dpop(
        "POST",
        &path,
        &alice.access_token,
        None,
        &[],
        srv.clock.now(),
    );
    let r_b = srv
        .client
        .post(srv.url(&path))
        .bearer_auth(&alice.access_token)
        .header(DPOP_HEADER, &dpop_valid)
        .send()
        .await
        .unwrap();
    assert_eq!(r_b.status(), StatusCode::UNAUTHORIZED);
    let b_b: Value = r_b.json().await.unwrap();
    assert_eq!(b_b["error"]["code"], json!("DPOP_PROOF_MISSING"));

    // (c) Duplicate X-Veil-DPoP header via HeaderMap::append
    let dpop_2 = alice.device.sign_dpop(
        "POST",
        &path,
        &alice.access_token,
        None,
        &[],
        srv.clock.now(),
    );
    let mut dup_headers = HeaderMap::new();
    dup_headers.append(
        HeaderName::from_static("x-veil-device-id"),
        HeaderValue::from_str(&alice.device.device_id).unwrap(),
    );
    dup_headers.append(
        HeaderName::from_static("x-veil-dpop"),
        HeaderValue::from_str(&dpop_valid).unwrap(),
    );
    dup_headers.append(
        HeaderName::from_static("x-veil-dpop"),
        HeaderValue::from_str(&dpop_2).unwrap(),
    );
    let r_c = srv
        .client
        .post(srv.url(&path))
        .bearer_auth(&alice.access_token)
        .headers(dup_headers)
        .send()
        .await
        .unwrap();
    assert_eq!(r_c.status(), StatusCode::UNAUTHORIZED);
    let b_c: Value = r_c.json().await.unwrap();
    assert_eq!(b_c["error"]["code"], json!("DPOP_PROOF_INVALID"));

    // (d) Tampered DPoP signature (signed for wrong body)
    let dpop_tampered = alice.device.sign_dpop(
        "POST",
        &path,
        &alice.access_token,
        None,
        br#"{"ttl_secs":30}"#,
        srv.clock.now(),
    );
    let r_d = srv
        .client
        .post(srv.url(&path))
        .bearer_auth(&alice.access_token)
        .header(DEVICE_ID_HEADER, &alice.device.device_id)
        .header(DPOP_HEADER, dpop_tampered)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(r#"{"ttl_secs":120}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_d.status(), StatusCode::UNAUTHORIZED);
    let b_d: Value = r_d.json().await.unwrap();
    assert_eq!(b_d["error"]["code"], json!("DPOP_PROOF_INVALID"));

    srv.teardown().await;
}

/// `T2-F04-06`: Blank (`%20`) and empty (`//edit-lease`) `resource_id` path segments fail closed.
#[tokio::test]
async fn t2_f04_06_post_blank_and_empty_resource_id_segment_rejected() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let path_space = format!("/v1/workspaces/{ws}/resources/%20/edit-lease");
    let (st_space, body_space, _) = srv
        .dpop_request(Method::POST, &path_space, &alice, None, Vec::new(), None)
        .await;
    assert_eq!(st_space, StatusCode::BAD_REQUEST, "{body_space}");

    let path_empty = format!("/v1/workspaces/{ws}/resources//edit-lease");
    assert!(
        canonicalize_dpop_path_and_query(&path_empty, None).is_err(),
        "DPoP canonicalizer must reject duplicate slash `//`"
    );
    let fallback_dpop = alice.device.sign_dpop(
        "POST",
        &path_space,
        &alice.access_token,
        None,
        &[],
        srv.clock.now(),
    );
    let resp_empty = srv
        .client
        .post(srv.url(&path_empty))
        .bearer_auth(&alice.access_token)
        .header(DEVICE_ID_HEADER, &alice.device.device_id)
        .header(DPOP_HEADER, fallback_dpop)
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            resp_empty.status(),
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND
        ),
        "empty segment must fail closed (400/401/404), got {}",
        resp_empty.status()
    );

    let path_missing_seg = format!("/v1/workspaces/{ws}/resources/edit-lease");
    let resp_missing = srv
        .client
        .post(srv.url(&path_missing_seg))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_missing.status(), StatusCode::NOT_FOUND);

    let (lst, lbody, _) = srv.get_workspace_leases(&alice, ws, None).await;
    assert_eq!(lst, StatusCode::OK);
    assert_eq!(lbody["leases"].as_array().unwrap().len(), 0);
    srv.teardown().await;
}

// ---- F5: DELETE .../edit-lease Boundaries ----

/// `T2-F05-01`: `DELETE` (`force=false`) by another user (`bob`) OR same user's other device
/// (`alice@dev_2`) returns `200 OK { released: false, forced: false }` and leaves lease intact.
#[tokio::test]
async fn t2_f05_01_delete_force_false_by_non_holder_or_other_device_is_noop() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice_d1 = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let alice_d2 = srv
        .enroll_second_device_for(&alice_d1, &unique_id("dev_a2"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice_d1.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice_d1, ws, res, None).await.1["acquired"],
        json!(true)
    );

    let (s_bob, b_bob, _) = srv
        .delete_lease(&bob, ws, res, Some("force=false"), None)
        .await;
    assert_eq!(s_bob, StatusCode::OK, "{b_bob}");
    assert_eq!(b_bob["released"], json!(false));
    assert_eq!(b_bob["forced"], json!(false));

    let (s_d2, b_d2, _) = srv
        .delete_lease(&alice_d2, ws, res, Some("force=false"), None)
        .await;
    assert_eq!(s_d2, StatusCode::OK, "{b_d2}");
    assert_eq!(b_d2["released"], json!(false));
    assert_eq!(b_d2["forced"], json!(false));

    let (_, single, _) = srv.get_single_lease(&alice_d1, ws, res).await;
    assert_eq!(single["active"], json!(true));
    assert_eq!(single["lease"]["is_self"], json!(true));
    srv.teardown().await;
}

/// `T2-F05-02`: `Editor` (`bob`) and `Viewer` (`viewer`) with valid TOTP step-up tokens sending
/// `DELETE ...?force=true` fail closed `403` with zero `edit_lease.force_release` audit entries.
#[tokio::test]
async fn t2_f05_02_delete_force_true_by_editor_and_viewer_forbidden() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let gadmin = srv
        .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let viewer = srv
        .provision_actor(&unique_id("viewer"), false, &unique_id("dev_v1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &viewer.user_id, WorkspaceRole::Viewer)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );

    let su_bob = srv.fresh_step_up(&bob).await;
    let (st_bob, b_bob, _) = srv
        .delete_lease(&bob, ws, res, Some("force=true"), Some(&su_bob))
        .await;
    assert_eq!(st_bob, StatusCode::FORBIDDEN, "{b_bob}");
    assert_eq!(b_bob["error"]["code"], json!("ROLE_INSUFFICIENT"));

    let su_v = srv.fresh_step_up(&viewer).await;
    let (st_v, b_v, _) = srv
        .delete_lease(&viewer, ws, res, Some("force=true"), Some(&su_v))
        .await;
    assert_eq!(st_v, StatusCode::FORBIDDEN, "{b_v}");
    assert_eq!(b_v["error"]["code"], json!("ROLE_INSUFFICIENT"));

    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(true)
    );
    let entries = srv.fetch_and_verify_audit_log(&gadmin).await;
    assert!(
        !entries
            .iter()
            .any(|e| e.action == "edit_lease.force_release"),
        "denied non-admin force-release must never write edit_lease.force_release"
    );
    srv.teardown().await;
}

/// `T2-F05-03`: Global Admin who is NOT a member of `ws_alpha` cannot bypass `force=true` (`403`).
#[tokio::test]
async fn t2_f05_03_delete_force_true_by_global_admin_non_member_forbidden() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let global_admin_non_member = srv
        .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );

    let su = srv.fresh_step_up(&global_admin_non_member).await;
    let (st, body, _) = srv
        .delete_lease(
            &global_admin_non_member,
            ws,
            res,
            Some("force=true"),
            Some(&su),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], json!("NO_ROLE_ASSIGNMENT"));
    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(true)
    );
    srv.teardown().await;
}

/// `T2-F05-04`: Workspace `owner` `DELETE ...?force=true` fails closed `403` for (a) missing,
/// (b) expired, (c) malformed, and (d) wrong-user `X-Veil-Step-Up`; zero force-release audits.
#[tokio::test]
async fn t2_f05_04_delete_force_true_step_up_validation_failures() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let gadmin = srv
        .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
        .await;
    let owner = srv
        .provision_actor(&unique_id("owner"), false, &unique_id("dev_o1"))
        .await;
    let admin = srv
        .provision_actor(&unique_id("admin"), false, &unique_id("dev_ad1"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    srv.grant_role(ws, None, &admin.user_id, WorkspaceRole::Admin)
        .await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 300 })))
            .await
            .1["acquired"],
        json!(true)
    );

    // (a) No X-Veil-Step-Up
    let (sa, ba, _) = srv
        .delete_lease(&owner, ws, res, Some("force=true"), None)
        .await;
    assert_eq!(sa, StatusCode::FORBIDDEN, "{ba}");
    assert_eq!(ba["error"]["code"], json!("TOTP_STEP_UP_REQUIRED"));

    // (c) Malformed X-Veil-Step-Up
    let (sc, bc, _) = srv
        .delete_lease(
            &owner,
            ws,
            res,
            Some("force=true"),
            Some("not_a_valid_step_up_token"),
        )
        .await;
    assert_eq!(sc, StatusCode::FORBIDDEN, "{bc}");
    assert_eq!(bc["error"]["code"], json!("TOTP_STEP_UP_INVALID"));

    // (d) Admin's valid step-up token presented by Owner (wrong user)
    let admin_su = srv.fresh_step_up(&admin).await;
    let (sd, bd, _) = srv
        .delete_lease(&owner, ws, res, Some("force=true"), Some(&admin_su))
        .await;
    assert_eq!(sd, StatusCode::FORBIDDEN, "{bd}");
    assert_eq!(bd["error"]["code"], json!("TOTP_STEP_UP_INVALID"));

    // (b) Expired X-Veil-Step-Up (advance past 300s step-up TTL; renew alice's lease to keep active)
    let owner_su = srv.fresh_step_up(&owner).await;
    srv.clock.advance_secs(200);
    assert_eq!(
        srv.post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 300 })))
            .await
            .1["acquired"],
        json!(true)
    );
    srv.clock.advance_secs(120); // owner_su is now 320s old (> 300s TTL)
    let (sb, bb, _) = srv
        .delete_lease(&owner, ws, res, Some("force=true"), Some(&owner_su))
        .await;
    assert_eq!(sb, StatusCode::FORBIDDEN, "{bb}");
    assert_eq!(bb["error"]["code"], json!("TOTP_STEP_UP_EXPIRED"));

    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(true)
    );
    let entries = srv.fetch_and_verify_audit_log(&gadmin).await;
    assert!(
        !entries
            .iter()
            .any(|e| e.action == "edit_lease.force_release")
    );
    srv.teardown().await;
}

/// `T2-F05-05`: `DELETE ...?force=true` with valid `X-Veil-Step-Up`, but `DPoP` signed WITHOUT
/// binding `X-Veil-Step-Up` OR signed for `?force=false`, fails closed `401 DPOP_PROOF_INVALID`.
#[tokio::test]
async fn t2_f05_05_delete_force_true_unbound_dpop_step_up_or_query_mismatch() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let owner = srv
        .provision_actor(&unique_id("owner"), true, &unique_id("dev_o1"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );
    let su = srv.fresh_step_up(&owner).await;
    let path_force = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease?force=true");
    let path_no_force = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease?force=false");

    // Case A: DPoP omits step-up binding
    let dpop_unbound = owner.device.sign_dpop(
        "DELETE",
        &path_force,
        &owner.access_token,
        None,
        &[],
        srv.clock.now(),
    );
    let r_a = srv
        .client
        .delete(srv.url(&path_force))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &su)
        .header(DEVICE_ID_HEADER, &owner.device.device_id)
        .header(DPOP_HEADER, dpop_unbound)
        .send()
        .await
        .unwrap();
    assert_eq!(r_a.status(), StatusCode::UNAUTHORIZED);
    let b_a: Value = r_a.json().await.unwrap();
    assert_eq!(b_a["error"]["code"], json!("DPOP_PROOF_INVALID"));

    // Case B: DPoP signed for `?force=false` sent to `?force=true`
    let dpop_wrong_query = owner.device.sign_dpop(
        "DELETE",
        &path_no_force,
        &owner.access_token,
        Some(&su),
        &[],
        srv.clock.now(),
    );
    let r_b = srv
        .client
        .delete(srv.url(&path_force))
        .bearer_auth(&owner.access_token)
        .header(STEP_UP_HEADER, &su)
        .header(DEVICE_ID_HEADER, &owner.device.device_id)
        .header(DPOP_HEADER, dpop_wrong_query)
        .send()
        .await
        .unwrap();
    assert_eq!(r_b.status(), StatusCode::UNAUTHORIZED);
    let b_b: Value = r_b.json().await.unwrap();
    assert_eq!(b_b["error"]["code"], json!("DPOP_PROOF_INVALID"));

    assert_eq!(
        srv.get_single_lease(&alice, ws, res).await.1["active"],
        json!(true)
    );
    srv.teardown().await;
}

/// `T2-F05-06`: `DELETE` targeting manifest IDs (`400 RESERVED_MANIFEST_RESOURCE_ID`), unknown
/// `resource_id` (`404`), and invalid `?force=maybe` (`400 INVALID_QUERY`).
#[tokio::test]
async fn t2_f05_06_delete_manifest_missing_resource_and_invalid_force_query() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    for manifest in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let (st, body, _) = srv.delete_lease(&alice, ws, manifest, None, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body["error"]["code"],
            json!("RESERVED_MANIFEST_RESOURCE_ID")
        );
    }

    let (st_miss, body_miss, _) = srv
        .delete_lease(&alice, ws, "res_missing", None, None)
        .await;
    assert_eq!(st_miss, StatusCode::NOT_FOUND, "{body_miss}");

    let (st_badq, body_badq, _) = srv
        .delete_lease(&alice, ws, res, Some("force=maybe"), None)
        .await;
    assert_eq!(st_badq, StatusCode::BAD_REQUEST, "{body_badq}");
    assert_eq!(body_badq["error"]["code"], json!("INVALID_QUERY"));
    srv.teardown().await;
}

// ---- F6: GET Single & Workspace Lease List Boundaries ----

/// `T2-F06-01`: `GET /v1/workspaces/ws_alpha/edit-leases` rejects `?limit=0`, `?limit=501`, and
/// `?limit=abc` with `400 Bad Request`.
#[tokio::test]
async fn t2_f06_01_get_list_invalid_limit_rejected_400() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    for (q, expected_code) in [
        ("limit=0", "INVALID_PAGINATION"),
        ("limit=501", "INVALID_PAGINATION"),
        ("limit=abc", "INVALID_QUERY"),
    ] {
        let (st, body, _) = srv.get_workspace_leases(&alice, ws, Some(q)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "query={q}: {body}");
        assert_eq!(body["error"]["code"], json!(expected_code));
    }
    srv.teardown().await;
}

/// `T2-F06-02`: With 3 active leases: `?limit=1` returns 1 entry with `truncated: true`;
/// `?limit=3`, omitted `?limit`, and `?limit=500` return all 3 entries with `truncated: false`.
#[tokio::test]
async fn t2_f06_02_get_list_limit_boundaries_and_truncation() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    for res in ["res_doc_1", "res_doc_2", "res_doc_3"] {
        srv.seed_resource(ws, res).await;
        assert_eq!(
            srv.post_lease(&alice, ws, res, None).await.1["acquired"],
            json!(true)
        );
    }

    let (s1, b1, _) = srv.get_workspace_leases(&alice, ws, Some("limit=1")).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(b1["leases"].as_array().unwrap().len(), 1);
    assert_eq!(b1["truncated"], json!(true));

    for query in [Some("limit=3"), None, Some("limit=500")] {
        let (st, body, _) = srv.get_workspace_leases(&alice, ws, query).await;
        assert_eq!(st, StatusCode::OK, "query={query:?}: {body}");
        assert_eq!(body["leases"].as_array().unwrap().len(), 3);
        assert_eq!(body["truncated"], json!(false));
    }
    srv.teardown().await;
}

/// `T2-F06-03`: Same user's second device (`alice@dev_2`) receives `is_self: false` and zero
/// `lease_token` from both single `GET` and workspace list `GET`.
#[tokio::test]
async fn t2_f06_03_get_endpoints_same_user_other_device_is_self_false() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice_d1 = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let alice_d2 = srv
        .enroll_second_device_for(&alice_d1, &unique_id("dev_a2"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice_d1.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice_d1, ws, res, None).await.1["acquired"],
        json!(true)
    );

    let (s1, b1, _) = srv.get_single_lease(&alice_d2, ws, res).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(b1["active"], json!(true));
    assert_eq!(b1["lease"]["holder_user_id"], json!(alice_d1.user_id));
    assert_eq!(b1["lease"]["is_self"], json!(false));
    assert!(!b1.to_string().contains("lease_token"));

    let (s2, b2, _) = srv.get_workspace_leases(&alice_d2, ws, None).await;
    assert_eq!(s2, StatusCode::OK);
    let leases = b2["leases"].as_array().unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0]["holder_user_id"], json!(alice_d1.user_id));
    assert_eq!(leases[0]["is_self"], json!(false));
    assert!(!b2.to_string().contains("lease_token"));
    srv.teardown().await;
}

/// `T2-F06-04`: `outsider` gets `403` and missing `X-Veil-DPoP` gets `401 DPOP_PROOF_MISSING`
/// on both `GET` endpoints.
#[tokio::test]
async fn t2_f06_04_get_endpoints_outsider_forbidden_and_missing_dpop_unauthorized() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let outsider = srv
        .provision_actor(&unique_id("outsider"), false, &unique_id("dev_out"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.get_single_lease(&outsider, ws, res).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        srv.get_workspace_leases(&outsider, ws, None).await.0,
        StatusCode::FORBIDDEN
    );

    for path in [
        format!("/v1/workspaces/{ws}/resources/{res}/edit-lease"),
        format!("/v1/workspaces/{ws}/edit-leases"),
    ] {
        let resp = srv
            .client
            .get(srv.url(&path))
            .bearer_auth(&alice.access_token)
            .header(DEVICE_ID_HEADER, &alice.device.device_id)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], json!("DPOP_PROOF_MISSING"));
    }
    srv.teardown().await;
}

/// `T2-F06-05`: Single `GET` rejects manifest IDs (`400 RESERVED_MANIFEST_RESOURCE_ID`) and
/// returns `404` for missing resource.
#[tokio::test]
async fn t2_f06_05_get_single_manifest_and_missing_resource_rejected() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    for manifest in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let (st, body, _) = srv.get_single_lease(&alice, ws, manifest).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body["error"]["code"],
            json!("RESERVED_MANIFEST_RESOURCE_ID")
        );
    }

    let (st_miss, body_miss, _) = srv.get_single_lease(&alice, ws, "res_missing").await;
    assert_eq!(st_miss, StatusCode::NOT_FOUND, "{body_miss}");
    srv.teardown().await;
}

// ---- F7: Cascade Release Boundaries ----

/// `T2-F07-01`: `POST /v1/auth/logout` is device-scoped (`alice@dev_1` logout releases `res_doc_1`
/// while `alice@dev_2`'s `res_doc_2` remains active).
#[tokio::test]
async fn t2_f07_01_cascade_logout_is_device_scoped() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice_d1 = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let alice_d2 = srv
        .enroll_second_device_for(&alice_d1, &unique_id("dev_a2"))
        .await;
    let ws = "ws_alpha";
    srv.seed_resource(ws, "res_doc_1").await;
    srv.seed_resource(ws, "res_doc_2").await;
    srv.grant_role(ws, None, &alice_d1.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice_d1, ws, "res_doc_1", None).await.1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&alice_d2, ws, "res_doc_2", None).await.1["acquired"],
        json!(true)
    );

    let resp = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&alice_d1.access_token)
        .json(&json!({ "refresh_token": alice_d1.refresh_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    assert_eq!(
        srv.get_single_lease(&alice_d2, ws, "res_doc_1").await.1["active"],
        json!(false)
    );
    let (_, d2_res2, _) = srv.get_single_lease(&alice_d2, ws, "res_doc_2").await;
    assert_eq!(d2_res2["active"], json!(true));
    assert_eq!(d2_res2["lease"]["is_self"], json!(true));
    srv.teardown().await;
}

/// `T2-F07-02`: Workspace role revocation is workspace-scoped (`ws_alpha` removal releases
/// `ws_alpha/res_doc_1` while preserving `ws_beta/res_doc_b1`).
#[tokio::test]
async fn t2_f07_02_cascade_role_revocation_is_workspace_scoped() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let owner = srv
        .provision_actor(&unique_id("owner"), true, &unique_id("dev_o1"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    srv.seed_resource("ws_alpha", "res_doc_1").await;
    srv.seed_resource("ws_beta", "res_doc_b1").await;
    srv.grant_role("ws_alpha", None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    srv.grant_role("ws_alpha", None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role("ws_beta", None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, "ws_alpha", "res_doc_1", None)
            .await
            .1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&alice, "ws_beta", "res_doc_b1", None)
            .await
            .1["acquired"],
        json!(true)
    );

    let su = srv.fresh_step_up(&owner).await;
    let payload = serde_json::to_vec(&json!({ "user_id": alice.user_id })).unwrap();
    let (rst, rbody, _) = srv
        .dpop_request(
            Method::POST,
            "/v1/policies/ws_alpha/roles/revoke",
            &owner,
            Some(&su),
            payload,
            Some("application/json"),
        )
        .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");

    assert_eq!(
        srv.get_single_lease(&owner, "ws_alpha", "res_doc_1")
            .await
            .1["active"],
        json!(false)
    );
    assert_eq!(
        srv.get_single_lease(&alice, "ws_beta", "res_doc_b1")
            .await
            .1["active"],
        json!(true)
    );
    srv.teardown().await;
}

/// `T2-F07-03`: `append_device_roster_statement` revoking `dev_1` while keeping `dev_2` active
/// releases `res_doc_1` while preserving `res_doc_2` across both backends.
#[tokio::test]
async fn t2_f07_03_cascade_device_roster_revocation_is_device_scoped() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice_d1 = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let alice_d2 = srv
            .enroll_second_device_for(&alice_d1, &unique_id("dev_a2"))
            .await;
        let ws = "ws_alpha";
        srv.seed_resource(ws, "res_doc_1").await;
        srv.seed_resource(ws, "res_doc_2").await;
        srv.grant_role(ws, None, &alice_d1.user_id, WorkspaceRole::Editor)
            .await;

        assert_eq!(
            srv.post_lease(&alice_d1, ws, "res_doc_1", None).await.1["acquired"],
            json!(true)
        );
        assert_eq!(
            srv.post_lease(&alice_d2, ws, "res_doc_2", None).await.1["acquired"],
            json!(true)
        );

        let now = srv.clock.now();
        let alice_rsk = gen_ed25519();
        let (reg_req, h1) = make_register_root_req(
            &alice_d1.user_id,
            &alice_rsk,
            &[&alice_d1.device, &alice_d2.device],
            now,
        );
        srv.key_vault
            .register_account_root_identity(reg_req)
            .await
            .unwrap();

        let (app_req, _) = make_append_roster_req(
            &alice_d1.user_id,
            &alice_d2.device.device_id,
            &alice_rsk,
            1,
            2,
            h1,
            vec![
                alice_d1
                    .device
                    .roster_entry(RosterDeviceStatus::Revoked, Some(now.timestamp())),
                alice_d2
                    .device
                    .roster_entry(RosterDeviceStatus::Active, None),
            ],
            now,
        );
        srv.key_vault
            .append_device_roster_statement(app_req)
            .await
            .unwrap();

        assert_eq!(
            srv.get_single_lease(&alice_d2, ws, "res_doc_1").await.1["active"],
            json!(false),
            "backend={backend:?}: revoked dev_1 lease must be deleted"
        );
        assert_eq!(
            srv.get_single_lease(&alice_d2, ws, "res_doc_2").await.1["active"],
            json!(true),
            "backend={backend:?}: active dev_2 lease must survive"
        );
        srv.teardown().await;
    }
}

/// `T2-F07-04`: Both `reset_account_root_identity` (case A) and `revoke_all_user_keys` (case B)
/// release ALL leases across every device and workspace for `alice` on both backends.
#[tokio::test]
async fn t2_f07_04_cascade_root_reset_and_revoke_all_user_keys() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let observer = srv
            .provision_actor(&unique_id("obs"), true, &unique_id("dev_obs"))
            .await;
        let alice_a_d1 = srv
            .provision_actor(&unique_id("alice_a"), false, &unique_id("dev_aa1"))
            .await;
        let alice_a_d2 = srv
            .enroll_second_device_for(&alice_a_d1, &unique_id("dev_aa2"))
            .await;
        let alice_b_d1 = srv
            .provision_actor(&unique_id("alice_b"), false, &unique_id("dev_ab1"))
            .await;
        let alice_b_d2 = srv
            .enroll_second_device_for(&alice_b_d1, &unique_id("dev_ab2"))
            .await;

        for (ws, res) in [
            ("ws_alpha", "res_a1"),
            ("ws_beta", "res_a2"),
            ("ws_alpha", "res_b1"),
            ("ws_beta", "res_b2"),
        ] {
            srv.seed_resource(ws, res).await;
        }
        for uid in [&observer.user_id, &alice_a_d1.user_id, &alice_b_d1.user_id] {
            srv.grant_role("ws_alpha", None, uid, WorkspaceRole::Editor)
                .await;
            srv.grant_role("ws_beta", None, uid, WorkspaceRole::Editor)
                .await;
        }

        // Case A: reset_account_root_identity
        assert_eq!(
            srv.post_lease(&alice_a_d1, "ws_alpha", "res_a1", None)
                .await
                .1["acquired"],
            json!(true)
        );
        assert_eq!(
            srv.post_lease(&alice_a_d2, "ws_beta", "res_a2", None)
                .await
                .1["acquired"],
            json!(true)
        );
        let now = srv.clock.now();
        let old_rsk = gen_ed25519();
        let new_rsk = gen_ed25519();
        let (reg_req, _) = make_register_root_req(
            &alice_a_d1.user_id,
            &old_rsk,
            &[&alice_a_d1.device, &alice_a_d2.device],
            now,
        );
        srv.key_vault
            .register_account_root_identity(reg_req)
            .await
            .unwrap();
        srv.key_vault
            .reset_account_root_identity(ResetAccountRootRequest {
                user_id: UserId::new(&alice_a_d1.user_id).unwrap(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                new_root_signing_pk_ed25519: ed25519_pk_bytes(&new_rsk),
                new_pq_signing_pk: None,
                now,
            })
            .await
            .unwrap();
        assert_eq!(
            srv.get_single_lease(&observer, "ws_alpha", "res_a1")
                .await
                .1["active"],
            json!(false)
        );
        assert_eq!(
            srv.get_single_lease(&observer, "ws_beta", "res_a2").await.1["active"],
            json!(false)
        );

        // Case B: revoke_all_user_keys
        assert_eq!(
            srv.post_lease(&alice_b_d1, "ws_alpha", "res_b1", None)
                .await
                .1["acquired"],
            json!(true)
        );
        assert_eq!(
            srv.post_lease(&alice_b_d2, "ws_beta", "res_b2", None)
                .await
                .1["acquired"],
            json!(true)
        );
        srv.key_vault
            .revoke_all_user_keys(&UserId::new(&alice_b_d1.user_id).unwrap(), now)
            .await
            .unwrap();
        assert_eq!(
            srv.get_single_lease(&observer, "ws_alpha", "res_b1")
                .await
                .1["active"],
            json!(false)
        );
        assert_eq!(
            srv.get_single_lease(&observer, "ws_beta", "res_b2").await.1["active"],
            json!(false)
        );

        srv.teardown().await;
    }
}

/// `T2-F07-05`: `append_workspace_authority_statement` promoting `alice` (`Editor -> Admin`)
/// preserves active lease, while subsequent downgrade (`Admin -> Viewer`) atomically deletes it.
#[tokio::test]
async fn t2_f07_05_cascade_workspace_authority_promotion_preserves_downgrade_deletes() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let owner = srv
            .provision_actor(&unique_id("owner"), true, &unique_id("dev_o1"))
            .await;
        let alice = srv
            .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
            .await;
        let ws = unique_id("ws_promo");
        srv.seed_resource(&ws, "res_doc_1").await;
        srv.grant_role(&ws, None, &owner.user_id, WorkspaceRole::Owner)
            .await;

        let now = srv.clock.now();
        let owner_rsk = gen_ed25519();
        let alice_rsk = gen_ed25519();
        let (or_req, _) = make_register_root_req(&owner.user_id, &owner_rsk, &[&owner.device], now);
        srv.key_vault
            .register_account_root_identity(or_req)
            .await
            .unwrap();
        let (ar_req, _) = make_register_root_req(&alice.user_id, &alice_rsk, &[&alice.device], now);
        srv.key_vault
            .register_account_root_identity(ar_req)
            .await
            .unwrap();

        let (s1, h1) = make_append_authority_req(
            &ws,
            1,
            [0u8; 32],
            &owner.user_id,
            &owner_rsk,
            &[
                (&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk),
                (&alice.user_id, WorkspaceAuthorityRole::Editor, &alice_rsk),
            ],
            now,
        );
        srv.policy_store
            .append_workspace_authority_statement(s1)
            .await
            .unwrap();
        assert_eq!(
            srv.post_lease(&alice, &ws, "res_doc_1", None).await.1["acquired"],
            json!(true)
        );

        // Case A: Promote Editor -> Admin (must preserve lease)
        let (s2, h2) = make_append_authority_req(
            &ws,
            2,
            h1,
            &owner.user_id,
            &owner_rsk,
            &[
                (&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk),
                (&alice.user_id, WorkspaceAuthorityRole::Admin, &alice_rsk),
            ],
            now,
        );
        srv.policy_store
            .append_workspace_authority_statement(s2)
            .await
            .unwrap();
        assert_eq!(
            srv.get_single_lease(&owner, &ws, "res_doc_1").await.1["active"],
            json!(true),
            "backend={backend:?}: Editor->Admin promotion must preserve lease"
        );

        // Case B: Downgrade Admin -> Viewer (must delete lease)
        let (s3, _) = make_append_authority_req(
            &ws,
            3,
            h2,
            &owner.user_id,
            &owner_rsk,
            &[
                (&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk),
                (&alice.user_id, WorkspaceAuthorityRole::Viewer, &alice_rsk),
            ],
            now,
        );
        srv.policy_store
            .append_workspace_authority_statement(s3)
            .await
            .unwrap();
        assert_eq!(
            srv.get_single_lease(&owner, &ws, "res_doc_1").await.1["active"],
            json!(false),
            "backend={backend:?}: Admin->Viewer downgrade must delete lease"
        );
        srv.teardown().await;
    }
}

// ---- F8: Pruning, Rate Limiting, OpenAPI & Untouched-File Boundaries ----

/// `T2-F08-01`: Exceeding dedicated edit-lease rate limit fails closed with `429` + `Retry-After`,
/// and advancing `TestClock` past the window recovers cleanly to `200 OK`.
#[tokio::test]
async fn t2_f08_01_edit_lease_rate_limit_429_and_window_recovery() {
    let srv = Story194Server::spawn_with_options(LeaseTestBackend::InMemory, true, 3, 60).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    for _ in 0..3 {
        let (st, _, _) = srv.post_lease(&alice, ws, res, None).await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st_429, body_429, hdrs_429) = srv.post_lease(&alice, ws, res, None).await;
    assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS, "{body_429}");
    assert_eq!(body_429["error"]["code"], json!("EDIT_LEASE_RATE_LIMITED"));
    assert!(hdrs_429.contains_key(reqwest::header::RETRY_AFTER));

    srv.clock.advance_secs(61);
    let (st_ok, body_ok, _) = srv.post_lease(&alice, ws, res, None).await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["acquired"], json!(true));
    srv.teardown().await;
}

/// `T2-F08-02`: Seed 150 expired leases in Live Postgres 16; rapid requests within throttle window
/// do not stall/error, and advancing `TestClock` across throttle intervals cleans expired rows
/// while preserving active rows.
#[tokio::test]
async fn t2_f08_02_postgres_bounded_batch_pruning_150_expired_leases() {
    if maybe_pg_database_url().is_none() {
        return;
    }
    let srv = Story194Server::spawn_with_options(LeaseTestBackend::Postgres, true, 500, 60).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let ws = "ws_alpha";
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    let now = srv.clock.now();
    let pool = srv.pg_pool().unwrap();
    for i in 0..150 {
        let res = format!("res_bulk_{i:03}");
        srv.seed_resource(ws, &res).await;
        sqlx::query(
            "INSERT INTO document_edit_leases (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(ws)
        .bind(&res)
        .bind(&alice.user_id)
        .bind(&alice.device.device_id)
        .bind(format!("tok_bulk_{i:03}"))
        .bind(now)
        .bind(now + TimeDelta::seconds(30))
        .execute(pool)
        .await
        .unwrap();
    }
    srv.seed_resource(ws, "res_survivor").await;
    assert_eq!(
        srv.post_lease(&alice, ws, "res_survivor", Some(json!({ "ttl_secs": 300 })))
            .await
            .1["acquired"],
        json!(true)
    );

    // Advance past 30s expiry; issue rapid consecutive requests within the 10s prune throttle
    srv.clock.advance_secs(35);
    for _ in 0..5 {
        let (st, body, _) = srv.get_workspace_leases(&alice, ws, None).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["leases"].as_array().unwrap().len(), 1);
    }

    // Advance past prune throttle interval and trigger again
    srv.clock.advance_secs(15);
    let (st2, body2, _) = srv.get_workspace_leases(&alice, ws, None).await;
    assert_eq!(st2, StatusCode::OK, "{body2}");

    let expired_left: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM document_edit_leases WHERE expires_at <= $1")
            .bind(srv.clock.now())
            .fetch_one(pool)
            .await
            .unwrap();
    let survivor_left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM document_edit_leases WHERE resource_id = 'res_survivor'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(expired_left, 0, "all 150 expired leases must be pruned");
    assert_eq!(survivor_left, 1, "active survivor lease must remain intact");
    srv.teardown().await;
}

/// `T2-F08-03`: `OpenAPI` `GET` response schemas have ZERO `lease_token` property, and `POST`
/// response marks `lease_token` optional (not in `required`).
#[test]
fn t2_f08_03_openapi_schemas_omit_lease_token_on_get_and_optional_on_post() {
    let spec_path = workspace_root().join("docs/openapi/veil-server-v1.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(spec_path).unwrap()).unwrap();
    let schemas = &doc["components"]["schemas"];

    for get_schema in [
        "GetEditLeaseResponse",
        "WorkspaceEditLeasesResponse",
        "WorkspaceEditLeaseEntry",
    ] {
        let props = schemas[get_schema]["properties"].as_object().unwrap();
        assert!(
            !props.contains_key("lease_token"),
            "GET schema `{get_schema}` must NOT contain lease_token"
        );
    }

    let post_schema = &schemas["DocumentEditLeaseResponse"];
    assert!(
        post_schema["properties"]
            .as_object()
            .unwrap()
            .contains_key("lease_token"),
        "DocumentEditLeaseResponse must declare lease_token property"
    );
    let required: Vec<&str> = post_schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !required.contains(&"lease_token"),
        "DocumentEditLeaseResponse must keep lease_token optional (omitted when acquired=false)"
    );
}

/// `T2-F08-04`: Assert zero diff vs `main` on all 7 explicitly untouched paths plus `Cargo.toml`
/// and `Cargo.lock` whenever `main` ref is resolvable (gracefully skips only on shallow CI
/// checkouts where `main` is absent).
#[test]
fn t2_f08_04_untouched_files_zero_diff_against_main() {
    let root = workspace_root();
    let verify = Command::new("git")
        .args(["rev-parse", "--verify", "main"])
        .current_dir(&root)
        .output();
    let Ok(verify_out) = verify else {
        eprintln!("SKIP(T2-F08-04): git unavailable in environment");
        return;
    };
    if !verify_out.status.success() {
        eprintln!("SKIP(T2-F08-04): shallow checkout without local `main` ref");
        return;
    }

    let diff_out = Command::new("git")
        .args(["diff", "--name-only", "main"])
        .current_dir(&root)
        .output()
        .expect("run git diff --name-only main");
    assert!(diff_out.status.success(), "git diff failed");
    let changed_files: Vec<String> = String::from_utf8_lossy(&diff_out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let untouched_prefixes_and_files = [
        "crates/veil-storage/",
        "crates/veil-desktop/tauri.conf.json",
        "crates/veil-desktop/capabilities/desktop-core.json",
        "crates/veil-desktop/src/security.rs",
        "scripts/audit-unsafe.sh",
        "deny.toml",
        ".cargo/audit.toml",
        "Cargo.toml",
        "Cargo.lock",
    ];

    for changed in &changed_files {
        for forbidden in untouched_prefixes_and_files {
            assert!(
                !(changed == forbidden
                    || (forbidden.ends_with('/') && changed.starts_with(forbidden))),
                "Untouched boundary violated: `{changed}` differs from `main` (matches `{forbidden}`)"
            );
        }
    }
}

/// `T2-F08-05`: Exhausting `alice`'s edit-lease rate limit leaves (a) `bob`'s `POST .../edit-lease`
/// and (b) `alice`'s non-lease workspace `GET` completely unaffected (`200 OK`).
#[tokio::test]
async fn t2_f08_05_edit_lease_rate_limit_actor_and_route_isolation() {
    let srv = Story194Server::spawn_with_options(LeaseTestBackend::InMemory, true, 2, 60).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    srv.seed_resource(ws, "res_doc_1").await;
    srv.seed_resource(ws, "res_doc_2").await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, "res_doc_1", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        srv.post_lease(&alice, ws, "res_doc_1", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        srv.post_lease(&alice, ws, "res_doc_1", None).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // (a) bob's edit-lease POST succeeds immediately
    let (st_bob, body_bob, _) = srv.post_lease(&bob, ws, "res_doc_2", None).await;
    assert_eq!(st_bob, StatusCode::OK, "{body_bob}");
    assert_eq!(body_bob["acquired"], json!(true));

    // (b) alice's non-lease workspace GET succeeds immediately
    let resp_ws = srv
        .client
        .get(srv.url(&format!("/v1/workspaces/{ws}/authority")))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_ws.status(), StatusCode::OK);
    srv.teardown().await;
}

// ===========================================================================
// TIER 3 — Cross-Feature Combinations (Server Cases: T3-01..04, 13, 15, 17)
// (T3-05 lives in story_194_edit_leases_pg_concurrency.rs)
// ===========================================================================

/// `T3-01`: `alice@dev_1` acquires -> `bob` sees conflict -> `dev_1` revoked -> `bob` immediately
/// acquires with zero clock advance, and `alice@dev_1`'s next request fails `401`.
#[tokio::test]
async fn t3_01_conflict_then_device_revocation_immediate_takeover() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );
    let (_, b_conf, _) = srv.post_lease(&bob, ws, res, None).await;
    assert_eq!(b_conf["acquired"], json!(false));

    let su = srv.fresh_step_up(&alice).await;
    let (rst, rbody, _) = srv
        .dpop_request(
            Method::POST,
            &format!("/v1/devices/{}/revoke", alice.device.device_id),
            &alice,
            Some(&su),
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");

    // No clock advance: bob immediately acquires
    let (bst, bbody, _) = srv.post_lease(&bob, ws, res, None).await;
    assert_eq!(bst, StatusCode::OK, "{bbody}");
    assert_eq!(bbody["acquired"], json!(true));
    assert_eq!(bbody["holder_user_id"], json!(bob.user_id));

    // alice@dev_1's next request fails 401
    let (ast, abody, _) = srv.get_single_lease(&alice, ws, res).await;
    assert_eq!(ast, StatusCode::UNAUTHORIZED, "{abody}");
    srv.teardown().await;
}

/// `T3-02`: `alice@dev_1` holds `res_doc_1` and `alice@dev_2` holds `res_doc_2`; `alice@dev_1`
/// logs out; `bob` immediately acquires `res_doc_1` while `res_doc_2` remains conflicted.
#[tokio::test]
async fn t3_02_multi_device_partial_logout_allows_selective_takeover() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice_d1 = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let alice_d2 = srv
        .enroll_second_device_for(&alice_d1, &unique_id("dev_a2"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    srv.seed_resource(ws, "res_doc_1").await;
    srv.seed_resource(ws, "res_doc_2").await;
    srv.grant_role(ws, None, &alice_d1.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice_d1, ws, "res_doc_1", None).await.1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&alice_d2, ws, "res_doc_2", None).await.1["acquired"],
        json!(true)
    );

    let resp = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&alice_d1.access_token)
        .json(&json!({ "refresh_token": alice_d1.refresh_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let (s1, b1, _) = srv.post_lease(&bob, ws, "res_doc_1", None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(b1["acquired"], json!(true));
    assert_eq!(b1["holder_user_id"], json!(bob.user_id));

    let (s2, b2, _) = srv.post_lease(&bob, ws, "res_doc_2", None).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(b2["acquired"], json!(false));
    assert_eq!(b2["holder_user_id"], json!(alice_d1.user_id));
    assert!(b2.get("lease_token").is_none());
    srv.teardown().await;
}

/// `T3-03`: Both `revoke_role_assignment` and `append_workspace_authority_statement` (Viewer
/// downgrade & removal) immediately drop `alice`'s leases, block `alice` (`403`), and allow `bob`
/// immediate takeover.
#[tokio::test]
async fn t3_03_role_revocation_and_authority_downgrade_drop_leases_and_block_retry() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let owner = srv
        .provision_actor(&unique_id("owner"), true, &unique_id("dev_o1"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;

    // Part A: HTTP revoke_role_assignment
    let ws1 = "ws_role_rev";
    srv.seed_resource(ws1, "res_doc_1").await;
    srv.seed_resource(ws1, "res_doc_2").await;
    srv.grant_role(ws1, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    srv.grant_role(ws1, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws1, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws1, "res_doc_1", None).await.1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&alice, ws1, "res_doc_2", None).await.1["acquired"],
        json!(true)
    );

    let su = srv.fresh_step_up(&owner).await;
    let payload = serde_json::to_vec(&json!({ "user_id": alice.user_id })).unwrap();
    let (rst, rbody, _) = srv
        .dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws1}/roles/revoke"),
            &owner,
            Some(&su),
            payload,
            Some("application/json"),
        )
        .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");

    assert_eq!(
        srv.post_lease(&alice, ws1, "res_doc_1", None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        srv.post_lease(&bob, ws1, "res_doc_1", None).await.1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&bob, ws1, "res_doc_2", None).await.1["acquired"],
        json!(true)
    );

    // Part B: append_workspace_authority_statement Viewer downgrade & removal
    let ws2 = "ws_auth_down";
    srv.seed_resource(ws2, "res_doc_1").await;
    srv.seed_resource(ws2, "res_doc_2").await;
    srv.grant_role(ws2, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    let now = srv.clock.now();
    let owner_rsk = gen_ed25519();
    let alice_rsk = gen_ed25519();
    let bob_rsk = gen_ed25519();
    let (or_req, _) = make_register_root_req(&owner.user_id, &owner_rsk, &[&owner.device], now);
    srv.key_vault
        .register_account_root_identity(or_req)
        .await
        .unwrap();
    let (ar_req, _) = make_register_root_req(&alice.user_id, &alice_rsk, &[&alice.device], now);
    srv.key_vault
        .register_account_root_identity(ar_req)
        .await
        .unwrap();
    let (br_req, _) = make_register_root_req(&bob.user_id, &bob_rsk, &[&bob.device], now);
    srv.key_vault
        .register_account_root_identity(br_req)
        .await
        .unwrap();

    let (a1, h1) = make_append_authority_req(
        ws2,
        1,
        [0u8; 32],
        &owner.user_id,
        &owner_rsk,
        &[
            (&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk),
            (&alice.user_id, WorkspaceAuthorityRole::Editor, &alice_rsk),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &bob_rsk),
        ],
        now,
    );
    srv.policy_store
        .append_workspace_authority_statement(a1)
        .await
        .unwrap();
    assert_eq!(
        srv.post_lease(&alice, ws2, "res_doc_1", None).await.1["acquired"],
        json!(true)
    );

    let (a2, _) = make_append_authority_req(
        ws2,
        2,
        h1,
        &owner.user_id,
        &owner_rsk,
        &[
            (&owner.user_id, WorkspaceAuthorityRole::Owner, &owner_rsk),
            (&alice.user_id, WorkspaceAuthorityRole::Viewer, &alice_rsk),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &bob_rsk),
        ],
        now,
    );
    srv.policy_store
        .append_workspace_authority_statement(a2)
        .await
        .unwrap();
    assert_eq!(
        srv.post_lease(&alice, ws2, "res_doc_1", None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        srv.post_lease(&bob, ws2, "res_doc_1", None).await.1["acquired"],
        json!(true)
    );
    srv.teardown().await;
}

/// `T3-04`: Across both `InMemory` and Live Postgres 16: `set_account_status`,
/// `revoke_account_and_all_keys`, `reset_account_root_identity`, and
/// `append_device_roster_statement` each atomically release affected leases and allow `bob`
/// immediate takeover without waiting for TTL expiry.
#[tokio::test]
async fn t3_04_account_suspension_revocation_root_reset_roster_revocation_dual_backend() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let bob = srv
            .provision_actor(&unique_id("bob"), true, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        // 1) set_account_status(Suspended)
        let u1_d1 = srv
            .provision_actor(&unique_id("u1"), false, &unique_id("dev_u1a"))
            .await;
        let u1_d2 = srv
            .enroll_second_device_for(&u1_d1, &unique_id("dev_u1b"))
            .await;
        srv.seed_resource(ws, "res_s1").await;
        srv.seed_resource(ws, "res_s2").await;
        srv.grant_role(ws, None, &u1_d1.user_id, WorkspaceRole::Editor)
            .await;
        assert_eq!(
            srv.post_lease(&u1_d1, ws, "res_s1", None).await.1["acquired"],
            json!(true)
        );
        assert_eq!(
            srv.post_lease(&u1_d2, ws, "res_s2", None).await.1["acquired"],
            json!(true)
        );
        srv.identity_store
            .set_account_status(
                &UserId::new(&u1_d1.user_id).unwrap(),
                AccountStatus::Suspended,
                srv.clock.now(),
            )
            .await
            .unwrap();
        assert_eq!(
            srv.post_lease(&bob, ws, "res_s1", None).await.1["acquired"],
            json!(true)
        );
        assert_eq!(
            srv.post_lease(&bob, ws, "res_s2", None).await.1["acquired"],
            json!(true)
        );

        // 2) revoke_account_and_all_keys
        let u2_d1 = srv
            .provision_actor(&unique_id("u2"), false, &unique_id("dev_u2a"))
            .await;
        srv.seed_resource(ws, "res_r1").await;
        srv.grant_role(ws, None, &u2_d1.user_id, WorkspaceRole::Editor)
            .await;
        assert_eq!(
            srv.post_lease(&u2_d1, ws, "res_r1", None).await.1["acquired"],
            json!(true)
        );
        srv.key_vault
            .revoke_account_and_all_keys(&UserId::new(&u2_d1.user_id).unwrap(), srv.clock.now())
            .await
            .unwrap();
        assert_eq!(
            srv.post_lease(&bob, ws, "res_r1", None).await.1["acquired"],
            json!(true)
        );

        // 3) reset_account_root_identity
        let u3_d1 = srv
            .provision_actor(&unique_id("u3"), false, &unique_id("dev_u3a"))
            .await;
        srv.seed_resource(ws, "res_rr1").await;
        srv.grant_role(ws, None, &u3_d1.user_id, WorkspaceRole::Editor)
            .await;
        assert_eq!(
            srv.post_lease(&u3_d1, ws, "res_rr1", None).await.1["acquired"],
            json!(true)
        );
        let now = srv.clock.now();
        let old_rsk = gen_ed25519();
        let new_rsk = gen_ed25519();
        let (reg3, _) = make_register_root_req(&u3_d1.user_id, &old_rsk, &[&u3_d1.device], now);
        srv.key_vault
            .register_account_root_identity(reg3)
            .await
            .unwrap();
        srv.key_vault
            .reset_account_root_identity(ResetAccountRootRequest {
                user_id: UserId::new(&u3_d1.user_id).unwrap(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                new_root_signing_pk_ed25519: ed25519_pk_bytes(&new_rsk),
                new_pq_signing_pk: None,
                now,
            })
            .await
            .unwrap();
        assert_eq!(
            srv.post_lease(&bob, ws, "res_rr1", None).await.1["acquired"],
            json!(true)
        );

        // 4) append_device_roster_statement
        let u4_d1 = srv
            .provision_actor(&unique_id("u4"), false, &unique_id("dev_u4a"))
            .await;
        let u4_d2 = srv
            .enroll_second_device_for(&u4_d1, &unique_id("dev_u4b"))
            .await;
        srv.seed_resource(ws, "res_ros1").await;
        srv.grant_role(ws, None, &u4_d1.user_id, WorkspaceRole::Editor)
            .await;
        assert_eq!(
            srv.post_lease(&u4_d1, ws, "res_ros1", None).await.1["acquired"],
            json!(true)
        );
        let now4 = srv.clock.now();
        let u4_rsk = gen_ed25519();
        let (reg4, h4) = make_register_root_req(
            &u4_d1.user_id,
            &u4_rsk,
            &[&u4_d1.device, &u4_d2.device],
            now4,
        );
        srv.key_vault
            .register_account_root_identity(reg4)
            .await
            .unwrap();
        let (app4, _) = make_append_roster_req(
            &u4_d1.user_id,
            &u4_d2.device.device_id,
            &u4_rsk,
            1,
            2,
            h4,
            vec![
                u4_d1
                    .device
                    .roster_entry(RosterDeviceStatus::Revoked, Some(now4.timestamp())),
                u4_d2.device.roster_entry(RosterDeviceStatus::Active, None),
            ],
            now4,
        );
        srv.key_vault
            .append_device_roster_statement(app4)
            .await
            .unwrap();
        assert_eq!(
            srv.post_lease(&bob, ws, "res_ros1", None).await.1["acquired"],
            json!(true)
        );

        srv.teardown().await;
    }
}

/// `T3-13` (server half): Client maps `res_doc_1 -> "Acquisition_Term_Sheet.docx"` locally;
/// server HTTP responses, Postgres rows, and audit logs contain ONLY opaque `res_doc_1` and ZERO
/// filename leakage.
#[tokio::test]
async fn t3_13_server_half_opaque_presence_zero_filename_leakage() {
    let client_local_manifest = [("res_doc_1", ZK_SENTINEL_TERM_SHEET)];
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let gadmin = srv
            .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
            .await;
        let alice = srv
            .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        let res = client_local_manifest[0].0;
        srv.seed_resource(ws, res).await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        let (_, b_acq, _) = srv.post_lease(&alice, ws, res, None).await;
        let (_, b_list, _) = srv.get_workspace_leases(&bob, ws, None).await;
        let (_, b_single, _) = srv.get_single_lease(&bob, ws, res).await;

        assert_eq!(b_list["leases"][0]["resource_id"], json!(res));
        assert_eq!(b_list["leases"][0]["holder_user_id"], json!(alice.user_id));
        assert_eq!(b_list["leases"][0]["is_self"], json!(false));

        let wire = format!("{b_acq}\n{b_list}\n{b_single}");
        assert_zero_knowledge_sentinels_absent(&wire, &format!("T3-13 {backend:?} wire"));
        if let Some(pool) = srv.pg_pool() {
            let rows: Vec<String> = sqlx::query_scalar(
                "SELECT workspace_id || '|' || resource_id || '|' || holder_user_id FROM document_edit_leases",
            )
            .fetch_all(pool)
            .await
            .unwrap();
            assert_zero_knowledge_sentinels_absent(&rows.join("\n"), "T3-13 PG rows");
        }
        let entries = srv.fetch_and_verify_audit_log(&gadmin).await;
        assert_zero_knowledge_sentinels_absent(
            &serde_json::to_string(&entries).unwrap(),
            &format!("T3-13 {backend:?} audit"),
        );
        srv.teardown().await;
    }
}

/// `T3-15`: Full server operational invariants end-to-end: fresh schema -> `migrate()` twice ->
/// 55 `API_ROUTES` + `OpenAPI` 3.1.0 sync -> `MIN`/`DEFAULT`/`MAX` TTL -> expiry & opportunistic
/// pruning -> rate limit `429` & window recovery.
#[tokio::test]
async fn t3_15_full_server_operational_invariants_end_to_end() {
    // Verify route manifest & OpenAPI parity
    assert_eq!(API_ROUTES.len(), 55);
    let spec: Value = serde_json::from_str(
        &std::fs::read_to_string(workspace_root().join("docs/openapi/veil-server-v1.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(spec["openapi"], json!("3.1.0"));

    for backend in active_backends() {
        let srv = Story194Server::spawn_with_options(backend, true, 5, 60).await;
        if let Some(pool) = srv.pg_pool() {
            // Idempotent second migrate()
            PostgresIdentityStore::new(pool.clone())
                .migrate()
                .await
                .unwrap();
        }
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let ws = "ws_alpha";
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.seed_resource(ws, "res_min").await;
        srv.seed_resource(ws, "res_def").await;
        srv.seed_resource(ws, "res_max").await;

        let (_, b_min, _) = srv
            .post_lease(
                &alice,
                ws,
                "res_min",
                Some(json!({ "ttl_secs": MIN_EDIT_LEASE_TTL_SECS })),
            )
            .await;
        assert_eq!(
            (parse_rfc3339(&b_min, "expires_at") - parse_rfc3339(&b_min, "acquired_at"))
                .num_seconds(),
            30
        );

        let (_, b_def, _) = srv.post_lease(&alice, ws, "res_def", Some(json!({}))).await;
        assert_eq!(
            (parse_rfc3339(&b_def, "expires_at") - parse_rfc3339(&b_def, "acquired_at"))
                .num_seconds(),
            120
        );

        let (_, b_max, _) = srv
            .post_lease(
                &alice,
                ws,
                "res_max",
                Some(json!({ "ttl_secs": MAX_EDIT_LEASE_TTL_SECS })),
            )
            .await;
        assert_eq!(
            (parse_rfc3339(&b_max, "expires_at") - parse_rfc3339(&b_max, "acquired_at"))
                .num_seconds(),
            300
        );

        // Advance past 30s expiry + 10s prune throttle -> 4th & 5th requests stay within 5/60s limit
        srv.clock.advance_secs(45);
        assert_eq!(
            srv.get_workspace_leases(&alice, ws, None).await.0,
            StatusCode::OK
        );
        if let Some(pool) = srv.pg_pool() {
            let expired_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM document_edit_leases WHERE expires_at <= $1",
            )
            .bind(srv.clock.now())
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(expired_cnt, 0, "res_min must be pruned in Postgres");
        }

        // Hit 5th allowed request, then 6th triggers 429
        assert_eq!(
            srv.get_single_lease(&alice, ws, "res_max").await.0,
            StatusCode::OK
        );
        let (st_429, b_429, _) = srv.get_single_lease(&alice, ws, "res_max").await;
        assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS, "{b_429}");
        assert_eq!(b_429["error"]["code"], json!("EDIT_LEASE_RATE_LIMITED"));

        // Advance past 60s window -> recovery
        srv.clock.advance_secs(61);
        assert_eq!(
            srv.get_single_lease(&alice, ws, "res_max").await.0,
            StatusCode::OK
        );
        srv.teardown().await;
    }
}

/// `T3-17` (server half): Same-user multi-device (`alice@dev_1` holds lease; `alice@dev_2` gets
/// `acquired: false, holder_user_id: alice, is_self: false` and zero `lease_token` across POST,
/// GET single, and GET list).
#[tokio::test]
async fn t3_17_server_half_same_user_multi_device_is_self_false_no_token() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice_d1 = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let alice_d2 = srv
        .enroll_second_device_for(&alice_d1, &unique_id("dev_a2"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice_d1.user_id, WorkspaceRole::Editor)
        .await;

    let (_, d1_acq, _) = srv.post_lease(&alice_d1, ws, res, None).await;
    let d1_tok = d1_acq["lease_token"].as_str().unwrap();

    let (sp, bp, _) = srv.post_lease(&alice_d2, ws, res, None).await;
    assert_eq!(sp, StatusCode::OK);
    assert_eq!(bp["acquired"], json!(false));
    assert_eq!(bp["holder_user_id"], json!(alice_d1.user_id));
    assert_eq!(bp["is_self"], json!(false));
    assert!(bp.get("lease_token").is_none());
    assert!(!bp.to_string().contains(d1_tok));

    let (sg, bg, _) = srv.get_single_lease(&alice_d2, ws, res).await;
    assert_eq!(sg, StatusCode::OK);
    assert_eq!(bg["active"], json!(true));
    assert_eq!(bg["lease"]["is_self"], json!(false));
    assert!(!bg.to_string().contains("lease_token"));
    assert!(!bg.to_string().contains(d1_tok));

    let (sl, bl, _) = srv.get_workspace_leases(&alice_d2, ws, None).await;
    assert_eq!(sl, StatusCode::OK);
    assert_eq!(bl["leases"][0]["is_self"], json!(false));
    assert!(!bl.to_string().contains("lease_token"));
    assert!(!bl.to_string().contains(d1_tok));
    srv.teardown().await;
}

// ===========================================================================
// TIER 4 — Real-World Application Scenarios (Server Cases: T4-01..05, 07, 08)
// ===========================================================================

/// `T4-01`: Normal Collaborative Handoff — `alice` acquires (`120s`), renews twice across `90s`,
/// `bob` lists Hub presence (`is_self: false`), `alice` releases, `bob` refreshes Hub (empty) and
/// acquires cleanly (`acquired: true, is_self: true`).
#[tokio::test]
async fn t4_01_normal_collaborative_handoff_server_e2e() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_docx_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    let t0 = srv.clock.now();
    let (_, a0, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
        .await;
    assert_eq!(a0["acquired"], json!(true));
    let mut prev_exp = parse_rfc3339(&a0, "expires_at");

    // Two 45s heartbeat renewals across 90s
    for _ in 0..2 {
        srv.clock.advance_secs(45);
        let (_, ar, _) = srv
            .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
            .await;
        assert_eq!(ar["acquired"], json!(true));
        let exp = parse_rfc3339(&ar, "expires_at");
        assert!(exp > prev_exp);
        prev_exp = exp;
    }
    assert_eq!(prev_exp, t0 + TimeDelta::seconds(210));

    // Bob opens Workspace Hub -> sees Alice's active presence badge
    let (_, bob_hub1, _) = srv.get_workspace_leases(&bob, ws, None).await;
    assert_eq!(bob_hub1["leases"].as_array().unwrap().len(), 1);
    assert_eq!(bob_hub1["leases"][0]["resource_id"], json!(res));
    assert_eq!(
        bob_hub1["leases"][0]["holder_user_id"],
        json!(alice.user_id)
    );
    assert_eq!(bob_hub1["leases"][0]["is_self"], json!(false));

    // Alice saves & closes -> DELETE releases lease
    let (_, del, _) = srv.delete_lease(&alice, ws, res, None, None).await;
    assert_eq!(del["released"], json!(true));

    // Bob refreshes Hub (badge gone) and opens editable -> acquired immediately
    let (_, bob_hub2, _) = srv.get_workspace_leases(&bob, ws, None).await;
    assert_eq!(bob_hub2["leases"].as_array().unwrap().len(), 0);
    let (_, bob_acq, _) = srv
        .post_lease(&bob, ws, res, Some(json!({ "ttl_secs": 120 })))
        .await;
    assert_eq!(bob_acq["acquired"], json!(true));
    assert_eq!(bob_acq["is_self"], json!(true));
    assert_eq!(bob_acq["holder_user_id"], json!(bob.user_id));
    srv.teardown().await;
}

/// `T4-02`: Accidental Concurrent Edit — advisory conflict never steals `alice`'s lease or
/// blocks `bob`'s read-only check; `alice` continues renewing undisturbed until release.
#[tokio::test]
async fn t4_02_accidental_concurrent_edit_advisory_non_blocking_server_e2e() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    let (_, a_acq, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
        .await;
    let a_tok = a_acq["lease_token"].as_str().unwrap().to_owned();

    // Bob attempts edit -> advisory conflict without stealing lease or leaking token
    let (bs, b_conf, _) = srv.post_lease(&bob, ws, res, None).await;
    assert_eq!(bs, StatusCode::OK);
    assert_eq!(b_conf["acquired"], json!(false));
    assert_eq!(b_conf["holder_user_id"], json!(alice.user_id));
    assert!(b_conf.get("lease_token").is_none());

    // Bob checks read-only status -> succeeds
    let (gs, b_get, _) = srv.get_single_lease(&bob, ws, res).await;
    assert_eq!(gs, StatusCode::OK);
    assert_eq!(b_get["active"], json!(true));

    // Alice continues renewing undisturbed with same lease_token
    srv.clock.advance_secs(45);
    let (_, a_ren, _) = srv
        .post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 120 })))
        .await;
    assert_eq!(a_ren["acquired"], json!(true));
    assert_eq!(a_ren["lease_token"], json!(a_tok));

    // Once Alice finishes and releases, Bob can acquire cleanly
    assert_eq!(
        srv.delete_lease(&alice, ws, res, None, None).await.1["released"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&bob, ws, res, None).await.1["acquired"],
        json!(true)
    );
    srv.teardown().await;
}

/// `T4-03`: Abandoned Session / Crash Expiry Takeover + Opportunistic Pruning (`InMemory` & PG 16):
/// `alice` acquires `30s` and crashes -> at `T+29s` `bob` gets `acquired: false` -> at `T+30s`
/// `bob` takes over atomically with fresh `lease_token` -> expired rows pruned in Postgres while
/// `bob`'s active row remains intact.
#[tokio::test]
async fn t4_03_abandoned_session_crash_expiry_takeover_and_pruning() {
    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let alice = srv
            .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        srv.seed_resource(ws, "res_doc_1").await;
        srv.seed_resource(ws, "res_abandoned_other").await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        let (_, a_acq, _) = srv
            .post_lease(&alice, ws, "res_doc_1", Some(json!({ "ttl_secs": 30 })))
            .await;
        let a_tok = a_acq["lease_token"].as_str().unwrap().to_owned();
        assert_eq!(
            srv.post_lease(
                &alice,
                ws,
                "res_abandoned_other",
                Some(json!({ "ttl_secs": 30 }))
            )
            .await
            .1["acquired"],
            json!(true)
        );

        // T + 29s: still blocked
        srv.clock.advance_secs(29);
        let (_, b_29, _) = srv.post_lease(&bob, ws, "res_doc_1", None).await;
        assert_eq!(b_29["acquired"], json!(false));
        assert!(b_29.get("lease_token").is_none());

        // T + 30s: atomic takeover
        srv.clock.advance_secs(1);
        let (_, b_30, _) = srv
            .post_lease(&bob, ws, "res_doc_1", Some(json!({ "ttl_secs": 120 })))
            .await;
        assert_eq!(b_30["acquired"], json!(true));
        assert_eq!(b_30["holder_user_id"], json!(bob.user_id));
        assert_ne!(b_30["lease_token"].as_str().unwrap(), a_tok);

        // Advance past prune throttle -> trigger opportunistic prune -> expired other row removed
        srv.clock.advance_secs(15);
        assert_eq!(
            srv.get_workspace_leases(&bob, ws, None).await.0,
            StatusCode::OK
        );
        if let Some(pool) = srv.pg_pool() {
            let expired_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM document_edit_leases WHERE expires_at <= $1",
            )
            .bind(srv.clock.now())
            .fetch_one(pool)
            .await
            .unwrap();
            let bob_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM document_edit_leases WHERE workspace_id = $1 AND resource_id = 'res_doc_1' AND holder_user_id = $2",
            )
            .bind(ws)
            .bind(&bob.user_id)
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(expired_cnt, 0);
            assert_eq!(bob_cnt, 1);
        }
        srv.teardown().await;
    }
}

/// `T4-04`: Workspace Admin Emergency Release Lock + Audited Takeover — non-admin force-release
/// fails `403`, Admin force-release with step-up emits opaque `edit_lease.force_release` passing
/// `verify_audit_chain`, `bob` takes over, and `alice`'s next renewal observes loss without
/// stealing `bob`'s lease.
#[tokio::test]
async fn t4_04_admin_emergency_force_release_audited_takeover() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let gadmin = srv
        .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
        .await;
    let ws_admin = srv
        .provision_actor(&unique_id("wsadmin"), false, &unique_id("dev_wa"))
        .await;
    let alice = srv
        .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_doc_1";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &ws_admin.user_id, WorkspaceRole::Admin)
        .await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, None).await.1["acquired"],
        json!(true)
    );
    assert_eq!(
        srv.post_lease(&bob, ws, res, None).await.1["acquired"],
        json!(false)
    );

    // Non-admin bob cannot force-release
    let bob_su = srv.fresh_step_up(&bob).await;
    let (bst, _, _) = srv
        .delete_lease(&bob, ws, res, Some("force=true"), Some(&bob_su))
        .await;
    assert_eq!(bst, StatusCode::FORBIDDEN);

    // Workspace Admin force-releases with step-up
    let adm_su = srv.fresh_step_up(&ws_admin).await;
    let (ast, abody, _) = srv
        .delete_lease(&ws_admin, ws, res, Some("force=true"), Some(&adm_su))
        .await;
    assert_eq!(ast, StatusCode::OK, "{abody}");
    assert_eq!(abody["released"], json!(true));
    assert_eq!(abody["forced"], json!(true));
    assert_eq!(abody["previous_holder_user_id"], json!(alice.user_id));

    // Bob immediately takes over
    let (_, bob_acq, _) = srv.post_lease(&bob, ws, res, None).await;
    assert_eq!(bob_acq["acquired"], json!(true));
    assert_eq!(bob_acq["holder_user_id"], json!(bob.user_id));

    // Alice's next heartbeat observes loss (`acquired: false`) and does NOT reclaim Bob's lease
    let (_, alice_hb, _) = srv.post_lease(&alice, ws, res, None).await;
    assert_eq!(alice_hb["acquired"], json!(false));
    assert_eq!(alice_hb["holder_user_id"], json!(bob.user_id));
    assert!(alice_hb.get("lease_token").is_none());

    // Audit chain verifies cleanly with opaque force-release record
    let entries = srv.fetch_and_verify_audit_log(&gadmin).await;
    let ev = entries
        .iter()
        .find(|e| e.action == "edit_lease.force_release")
        .expect("missing edit_lease.force_release audit entry");
    assert_eq!(ev.actor_user_id, ws_admin.user_id);
    assert_eq!(ev.workspace_id.as_deref(), Some(ws));
    assert_eq!(ev.resource_id.as_deref(), Some(res));
    assert_eq!(
        ev.metadata_json["previous_holder_user_id"],
        json!(alice.user_id)
    );
    srv.teardown().await;
}

/// `T4-05`: Compromised Device Revocation Mid-Edit — `alice@dev_1` holds active lease -> `dev_1`
/// revoked -> server cascades deletion immediately -> `bob` acquires with zero TTL wait ->
/// `alice@dev_1` rejected `401`.
#[tokio::test]
async fn t4_05_compromised_device_revocation_mid_edit_immediate_takeover() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let alice = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_a1"))
        .await;
    let bob = srv
        .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
        .await;
    let ws = "ws_alpha";
    let res = "res_confidential";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    assert_eq!(
        srv.post_lease(&alice, ws, res, Some(json!({ "ttl_secs": 300 })))
            .await
            .1["acquired"],
        json!(true)
    );

    let su = srv.fresh_step_up(&alice).await;
    let (rst, rbody, _) = srv
        .dpop_request(
            Method::POST,
            &format!("/v1/devices/{}/revoke", alice.device.device_id),
            &alice,
            Some(&su),
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");

    // Bob immediately takes over without waiting for 300s TTL
    let (bst, bbody, _) = srv.post_lease(&bob, ws, res, None).await;
    assert_eq!(bst, StatusCode::OK, "{bbody}");
    assert_eq!(bbody["acquired"], json!(true));
    assert_eq!(bbody["holder_user_id"], json!(bob.user_id));

    // Compromised device's next heartbeat fails 401
    let (ast, _, _) = srv.post_lease(&alice, ws, res, None).await;
    assert_eq!(ast, StatusCode::UNAUTHORIZED);
    srv.teardown().await;
}

/// `T4-07`: Same-User Multi-Device Editing (`dev_1` laptop vs `dev_2` workstation) — device-scoped
/// leases prevent silent clobbering, never leak `dev_1`'s `lease_token` to `dev_2`, and transition
/// cleanly to `dev_2` once `dev_1` releases.
#[tokio::test]
async fn t4_07_same_user_multi_device_editing_lifecycle() {
    let srv = Story194Server::spawn(LeaseTestBackend::InMemory).await;
    let laptop = srv
        .provision_actor(&unique_id("alice"), true, &unique_id("dev_laptop"))
        .await;
    let workstation = srv
        .enroll_second_device_for(&laptop, &unique_id("dev_workstation"))
        .await;
    let ws = "ws_alpha";
    let res = "res_md_notes";
    srv.seed_resource(ws, res).await;
    srv.grant_role(ws, None, &laptop.user_id, WorkspaceRole::Editor)
        .await;

    let (_, l_acq, _) = srv.post_lease(&laptop, ws, res, None).await;
    assert_eq!(l_acq["acquired"], json!(true));
    let laptop_tok = l_acq["lease_token"].as_str().unwrap().to_owned();

    // Workstation lists Hub & attempts acquire -> is_self: false, no lease_token
    let (_, w_list, _) = srv.get_workspace_leases(&workstation, ws, None).await;
    assert_eq!(w_list["leases"][0]["is_self"], json!(false));
    assert!(!w_list.to_string().contains(&laptop_tok));

    let (_, w_conf, _) = srv.post_lease(&workstation, ws, res, None).await;
    assert_eq!(w_conf["acquired"], json!(false));
    assert_eq!(w_conf["is_self"], json!(false));
    assert!(w_conf.get("lease_token").is_none());

    // Laptop closes tab & releases -> workstation acquires cleanly with distinct token
    assert_eq!(
        srv.delete_lease(&laptop, ws, res, None, None).await.1["released"],
        json!(true)
    );
    let (_, w_acq, _) = srv.post_lease(&workstation, ws, res, None).await;
    assert_eq!(w_acq["acquired"], json!(true));
    assert_eq!(w_acq["is_self"], json!(true));
    assert_ne!(w_acq["lease_token"].as_str().unwrap(), laptop_tok);
    srv.teardown().await;
}

/// `T4-08` (server half): Full-lifecycle Zero-Knowledge, Lease-Token Secrecy, Audit Chain, and
/// Untouched-File Audit across 5 opaque document resources representing `.md`, `.txt`, `.docx`,
/// `.xlsx`, `.pptx`.
#[tokio::test]
async fn t4_08_full_server_zero_knowledge_secrecy_and_untouched_audit() {
    let client_only_docs = [
        ("res_fmt_md", "notes.md", ZK_SENTINEL_PATH),
        ("res_fmt_txt", "draft.txt", ZK_SENTINEL_PATH),
        ("res_fmt_docx", ZK_SENTINEL_FILENAME, ZK_SENTINEL_PATH),
        ("res_fmt_xlsx", "budget.xlsx", ZK_SENTINEL_PATH),
        ("res_fmt_pptx", "board_deck.pptx", ZK_SENTINEL_PATH),
    ];
    // Client-side local plaintext (ZK_SENTINEL_PLAINTEXT) stays strictly local.

    for backend in active_backends() {
        let srv = Story194Server::spawn(backend).await;
        let gadmin = srv
            .provision_actor(&unique_id("gadmin"), true, &unique_id("dev_ga"))
            .await;
        let alice = srv
            .provision_actor(&unique_id("alice"), false, &unique_id("dev_a1"))
            .await;
        let bob = srv
            .provision_actor(&unique_id("bob"), false, &unique_id("dev_b1"))
            .await;
        let ws = "ws_alpha";
        srv.grant_role(ws, None, &gadmin.user_id, WorkspaceRole::Admin)
            .await;
        srv.grant_role(ws, None, &alice.user_id, WorkspaceRole::Editor)
            .await;
        srv.grant_role(ws, None, &bob.user_id, WorkspaceRole::Editor)
            .await;

        let mut issued_tokens = Vec::new();
        let mut wire_log = String::new();

        for (res_id, _local_name, _local_path) in client_only_docs {
            srv.seed_resource(ws, res_id).await;
            let (s_acq, b_acq, _) = srv.post_lease(&alice, ws, res_id, None).await;
            assert_eq!(s_acq, StatusCode::OK);
            let tok = b_acq["lease_token"].as_str().unwrap().to_owned();
            issued_tokens.push(tok);
            wire_log.push_str(&b_acq.to_string());

            // Conflict & GET must never leak any lease_token
            let (_, b_conf, _) = srv.post_lease(&bob, ws, res_id, None).await;
            assert_eq!(b_conf["acquired"], json!(false));
            assert!(b_conf.get("lease_token").is_none());
            let (_, b_get, _) = srv.get_single_lease(&bob, ws, res_id).await;
            assert!(!b_get.to_string().contains("lease_token"));
            wire_log.push_str(&b_conf.to_string());
            wire_log.push_str(&b_get.to_string());
        }

        let (_, b_list, _) = srv.get_workspace_leases(&bob, ws, None).await;
        assert_eq!(b_list["leases"].as_array().unwrap().len(), 5);
        assert!(!b_list.to_string().contains("lease_token"));
        for tok in &issued_tokens {
            assert!(!b_list.to_string().contains(tok));
        }
        wire_log.push_str(&b_list.to_string());

        // Inspect Postgres rows if PG backend active
        if let Some(pool) = srv.pg_pool() {
            let db_rows: Vec<String> = sqlx::query_scalar(
                "SELECT workspace_id || '|' || resource_id || '|' || holder_user_id || '|' || holder_device_id \
                 FROM document_edit_leases",
            )
            .fetch_all(pool)
            .await
            .unwrap();
            assert_eq!(db_rows.len(), 5);
            assert_zero_knowledge_sentinels_absent(&db_rows.join("\n"), "T4-08 PG rows");
        }

        // Force-release one resource and verify full audit chain & token/sentinel absence
        let su = srv.fresh_step_up(&gadmin).await;
        let (fst, fbody, _) = srv
            .delete_lease(&gadmin, ws, "res_fmt_docx", Some("force=true"), Some(&su))
            .await;
        assert_eq!(fst, StatusCode::OK, "{fbody}");
        wire_log.push_str(&fbody.to_string());

        let entries = srv.fetch_and_verify_audit_log(&gadmin).await;
        let audit_str = serde_json::to_string(&entries).unwrap();
        assert_zero_knowledge_sentinels_absent(&wire_log, &format!("T4-08 {backend:?} wire"));
        assert_zero_knowledge_sentinels_absent(&audit_str, &format!("T4-08 {backend:?} audit"));
        for tok in &issued_tokens {
            assert!(
                !audit_str.contains(tok),
                "lease_token leaked into audit log"
            );
        }

        srv.teardown().await;
    }

    // Re-verify untouched-file boundary
    t2_f08_04_untouched_files_zero_diff_against_main();
}
