//! Live PostgreSQL 16 concurrency and ADR-005 lock-hierarchy deadlock stress E2E suite
//! for GitHub Issue #194 (Zero-Knowledge Advisory Document Edit Leases).
//!
//! Covers:
//! - `T2-F03-04`: 16-way barrier-synchronized concurrent `POST .../edit-lease` race on the same
//!   `(workspace_id, resource_id)` — exactly 1 winner with `lease_token`, 15 losers without
//!   `lease_token`, zero `40P01` deadlocks, zero HTTP `500`s.
//! - `T2-F03-05`: Concurrent lease renewals in mixed forward/reverse resource order racing against
//!   multi-row L5 cascade deletes (`revoke_device_key`, `revoke_role_assignment`,
//!   `POST /v1/auth/logout`) — zero `40P01` deadlocks, zero HTTP `500`s, zero surviving rows for
//!   revoked/logged-out entities.
//! - `T3-05`: 32-task full mixed workload (`POST` acquire/renew, `DELETE` self/force-release,
//!   `GET` list, `POST /v1/auth/logout`, `revoke_device_key`, `revoke_role_assignment`) across 6
//!   shared resources — zero `40P01` deadlocks, zero HTTP `500`s, full post-race SQL invariants.
//!
//! All tests are marked `#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]`
//! and honor `VEIL_TEST_DATABASE_URL` + `VEIL_REQUIRE_PG_TESTS=1`.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeZone as _, Utc};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use veil_core::crypto::{ClientKeyPair, Ed25519SigningKey, MemoryLockPolicy, sha256_digest};
use veil_core::dpop::{
    DEVICE_ID_HEADER, DEVICE_SELF_POP_KEM_ALG_X25519, DPOP_HEADER, DPOP_NONCE_LEN,
    build_device_self_pop_transcript, build_http_dpop_transcript, canonicalize_dpop_path_and_query,
    encode_b64url_nopad, format_dpop_proof_header,
};
use veil_core::storage::BlobId;
use veil_core::{ResourceId, UserId, WorkspaceId};

use veil_server::config::{Argon2Config, ServerConfig};
use veil_server::http::{AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router};
use veil_server::keys::{OpaqueResourceRecord, WkekEpochStatus};
use veil_server::policy::{WorkspaceRole, WorkspaceRoleAssignment};
use veil_server::store::{
    Clock, KeyVaultStore, PolicyStore, PostgresIdentityStore, PostgresKeyVaultStore,
    PostgresPolicyStore, TestClock,
};

const TEST_BOOTSTRAP_TOKEN: &str = "bootstrap_story194_pg_concurrency_0123456789abcdef";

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
                "SKIP(pg-concurrency): VEIL_TEST_DATABASE_URL unset (set VEIL_REQUIRE_PG_TESTS=1 to fail hard)"
            );
            None
        }
    }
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

#[derive(Clone)]
struct EnrolledDevice {
    device_id: String,
    ed25519_sk: Arc<Ed25519SigningKey>,
}

impl EnrolledDevice {
    fn from_signing_key(device_id: String, sk: Ed25519SigningKey) -> Self {
        Self {
            device_id,
            ed25519_sk: Arc::new(sk),
        }
    }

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
}

#[derive(Clone)]
struct PgActor {
    user_id: String,
    access_token: String,
    refresh_token: String,
    step_up_token: String,
    device: EnrolledDevice,
}

struct PgConcurrencyServer {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    admin_pool: PgPool,
    scoped_pool: PgPool,
    schema_name: String,
    policy_store: Arc<PostgresPolicyStore>,
    key_vault: Arc<PostgresKeyVaultStore>,
    handle: tokio::task::JoinHandle<()>,
}

impl PgConcurrencyServer {
    async fn spawn(db_url: &str, max_connections: u32) -> Self {
        let schema_name = format!("veil_t194_pgc_{}", Uuid::new_v4().simple());
        let admin_pool = PgPoolOptions::new()
            .max_connections(2)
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

        let identity_store = Arc::new(PostgresIdentityStore::new(scoped_pool.clone()));
        identity_store
            .migrate()
            .await
            .expect("apply migrations in isolated schema");
        sqlx::query(
            "INSERT INTO accounts (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at) \
             VALUES ('usr_seed', 'usr_seed', 'hash', 'user', 'active', 1, NOW(), NOW()) ON CONFLICT (user_id) DO NOTHING",
        )
        .execute(&scoped_pool)
        .await
        .expect("seed usr_seed account");

        let policy_store = Arc::new(PostgresPolicyStore::new(scoped_pool.clone()));
        let key_vault = Arc::new(PostgresKeyVaultStore::new(scoped_pool.clone()));

        let mut config = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some("44".repeat(32)),
            "VEIL_CAPABILITY_SIGNING_KEY" => Some("77".repeat(32)),
            "VEIL_ADMIN_BOOTSTRAP_TOKEN" => Some(TEST_BOOTSTRAP_TOKEN.to_owned()),
            "VEIL_REQUIRE_DEVICE_POP" => Some("true".to_owned()),
            "VEIL_EDIT_LEASE_RATE_LIMIT_MAX_REQUESTS" => Some("5000".to_owned()),
            "VEIL_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS" => Some("60".to_owned()),
            _ => None,
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.auth_rate_limit_max_requests = 5000;

        let clock = Arc::new(TestClock::new(
            Utc.with_ymd_and_hms(2026, 8, 1, 12, 0, 0).unwrap(),
        ));

        let state = AppState::with_postgres(
            Arc::new(config),
            Arc::clone(&identity_store),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .expect("build postgres app state");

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
            admin_pool,
            scoped_pool,
            schema_name,
            policy_store,
            key_vault,
            handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn teardown(self) {
        self.handle.abort();
        self.scoped_pool.close().await;
        sqlx::query(&format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.schema_name
        ))
        .execute(&self.admin_pool)
        .await
        .expect("drop isolated concurrency schema");
        self.admin_pool.close().await;
    }

    async fn provision_actor(
        &self,
        username: &str,
        password: &str,
        bootstrap_admin: bool,
        device_id: &str,
    ) -> PgActor {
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

        let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let x25519_pk = kp.public_key().as_bytes();
        let ed25519_sk = gen_ed25519();
        let ed25519_pk = ed25519_pk_bytes(&ed25519_sk);
        let ts_unix_secs = self.clock.now().timestamp();
        let mut nonce = [0u8; DPOP_NONCE_LEN];
        nonce[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        let access_sha = sha256_digest(access_token.as_bytes());
        let step_up_sha = sha256_digest(step_up_token.as_bytes());
        let pop_transcript = build_device_self_pop_transcript(
            &user_id,
            device_id,
            DEVICE_SELF_POP_KEM_ALG_X25519,
            x25519_pk,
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
            .bearer_auth(&access_token)
            .header(STEP_UP_HEADER, &step_up_token)
            .json(&json!({
                "device_id": device_id,
                "label": format!("pgc-{device_id}"),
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

        PgActor {
            user_id,
            access_token,
            refresh_token,
            step_up_token,
            device: EnrolledDevice::from_signing_key(device_id.to_owned(), ed25519_sk),
        }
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

    async fn grant_role(&self, workspace_id: &str, user_id: &str, role: WorkspaceRole) {
        let now = self.clock.now();
        self.policy_store
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: WorkspaceId::new(workspace_id).unwrap(),
                resource_id: None,
                user_id: UserId::new(user_id).unwrap(),
                role,
                granted_by: UserId::new(user_id).unwrap(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_dpop_http(
    client: &Client,
    base_url: &str,
    method: Method,
    path_and_query: &str,
    actor: &PgActor,
    step_up: Option<&str>,
    body: Vec<u8>,
    content_type: Option<&str>,
    now: DateTime<Utc>,
) -> (StatusCode, Value) {
    let dpop = actor.device.sign_dpop(
        method.as_str(),
        path_and_query,
        &actor.access_token,
        step_up,
        &body,
        now,
    );
    let mut req = client
        .request(method, format!("{base_url}{path_and_query}"))
        .bearer_auth(&actor.access_token)
        .header(DEVICE_ID_HEADER, &actor.device.device_id)
        .header(DPOP_HEADER, dpop);
    if let Some(su) = step_up {
        req = req.header(STEP_UP_HEADER, su);
    }
    if let Some(ct) = content_type {
        req = req.header(reqwest::header::CONTENT_TYPE, ct);
    }
    let resp = req.body(body).send().await.unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    let body_json: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (status, body_json)
}

fn assert_no_deadlock_or_500(status: StatusCode, body: &Value, context: &str) {
    let serialized = body.to_string();
    assert_ne!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{context}: unexpected HTTP 500: {serialized}"
    );
    assert!(
        !serialized.contains("40P01") && !serialized.to_ascii_lowercase().contains("deadlock"),
        "{context}: PostgreSQL 40P01 deadlock detected in response: {serialized}"
    );
}

async fn assert_post_race_db_invariants(
    pool: &PgPool,
    revoked_devices: &[String],
    revoked_users_in_ws: &[(String, String)],
) {
    type LeaseRowTuple = (
        String,
        String,
        String,
        String,
        String,
        DateTime<Utc>,
        DateTime<Utc>,
    );

    let rows: Vec<LeaseRowTuple> = sqlx::query_as(
        "SELECT workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at \
         FROM document_edit_leases",
    )
    .fetch_all(pool)
    .await
    .expect("query document_edit_leases post-race");

    let mut seen_keys = HashSet::new();
    let mut seen_tokens = HashSet::new();
    for (
        workspace_id,
        resource_id,
        holder_user_id,
        holder_device_id,
        lease_token,
        acquired_at,
        expires_at,
    ) in &rows
    {
        assert!(
            expires_at > acquired_at,
            "DB invariant violated: expires_at <= acquired_at for ({workspace_id}, {resource_id})",
        );
        assert_ne!(lease_token, "", "DB invariant violated: empty lease_token");
        assert!(
            seen_keys.insert((workspace_id.clone(), resource_id.clone())),
            "DB invariant violated: duplicate (workspace_id, resource_id)"
        );
        assert!(
            seen_tokens.insert(lease_token.clone()),
            "DB invariant violated: duplicate lease_token across rows"
        );
        assert!(
            !revoked_devices.contains(holder_device_id),
            "DB invariant violated: revoked/logged-out device {holder_device_id} still holds lease on ({workspace_id}, {resource_id})",
        );
        for (ws, uid) in revoked_users_in_ws {
            assert!(
                !(workspace_id == ws && holder_user_id == uid),
                "DB invariant violated: removed member {uid} still holds lease in {ws}"
            );
        }
    }
}

/// `T2-F03-04`: 16 concurrent barrier-synchronized tasks racing `POST .../edit-lease` on the exact
/// same `(ws_alpha, res_doc_1)`.
/// Assert: exactly 1 `acquired: true` with `lease_token`, 15 `acquired: false` without
/// `lease_token`, 0 `40P01`, 0 HTTP `500`, and DB holds exactly 1 row for the winner.
#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f03_04_pg_16_way_concurrent_acquire_single_winner() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let srv = PgConcurrencyServer::spawn(&db_url, 20).await;
    let ws = unique_id("ws_alpha");
    let res = unique_id("res_doc_1");
    srv.seed_resource(&ws, &res).await;

    let mut actors = Vec::with_capacity(16);
    for i in 0..16 {
        let actor = srv
            .provision_actor(
                &format!("racer_{i}_{}", Uuid::new_v4().simple()),
                "CorrectHorseBatteryStaple99!",
                i == 0,
                &unique_id(&format!("dev_racer_{i}")),
            )
            .await;
        srv.grant_role(&ws, &actor.user_id, WorkspaceRole::Editor)
            .await;
        actors.push(actor);
    }

    let barrier = Arc::new(Barrier::new(16));
    let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
    let now = srv.clock.now();
    let mut handles = Vec::with_capacity(16);

    for (idx, actor) in actors.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let path = path.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let (status, body) = send_dpop_http(
                &client,
                &base_url,
                Method::POST,
                &path,
                &actor,
                None,
                br#"{"ttl_secs":120}"#.to_vec(),
                Some("application/json"),
                now,
            )
            .await;
            (idx, actor.user_id, actor.device.device_id, status, body)
        }));
    }

    let mut winners = Vec::new();
    let mut losers = 0usize;
    for handle in handles {
        let (idx, user_id, device_id, status, body) = handle.await.unwrap();
        assert_no_deadlock_or_500(status, &body, &format!("T2-F03-04 task {idx}"));
        assert_eq!(status, StatusCode::OK, "task {idx} status: {body}");
        if body["acquired"] == json!(true) {
            assert_eq!(body["is_self"], json!(true));
            assert_eq!(body["holder_user_id"], json!(user_id));
            let tok = body["lease_token"]
                .as_str()
                .expect("winner must receive lease_token");
            assert_ne!(tok, "");
            winners.push((user_id, device_id, tok.to_owned()));
        } else {
            assert_eq!(body["acquired"], json!(false));
            assert_eq!(body["is_self"], json!(false));
            assert!(
                body.get("lease_token").is_none(),
                "loser task {idx} must NOT receive lease_token: {body}"
            );
            losers += 1;
        }
    }

    assert_eq!(winners.len(), 1, "expected exactly 1 winner out of 16");
    assert_eq!(losers, 15, "expected exactly 15 losers out of 16");

    let (winner_uid, winner_dev, winner_tok) = &winners[0];
    let (db_uid, db_dev, db_tok): (String, String, String) = sqlx::query_as(
        "SELECT holder_user_id, holder_device_id, lease_token FROM document_edit_leases \
         WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(&ws)
    .bind(&res)
    .fetch_one(&srv.scoped_pool)
    .await
    .expect("winner lease row must exist");
    assert_eq!(&db_uid, winner_uid);
    assert_eq!(&db_dev, winner_dev);
    assert_eq!(&db_tok, winner_tok);

    assert_post_race_db_invariants(&srv.scoped_pool, &[], &[]).await;
    srv.teardown().await;
}

/// `T2-F03-05`: `alice` holds 12 leases while 8 concurrent tasks renew/acquire those 12 resources
/// in mixed forward/reverse order AND 4 concurrent tasks execute `revoke_device_key` /
/// `revoke_role_assignment` / `POST /v1/auth/logout` (multi-row L5 deletes using
/// `ORDER BY workspace_id ASC, resource_id ASC FOR UPDATE`).
/// Assert: 0 `40P01`, 0 HTTP `500`, zero surviving rows for revoked/logged-out device/member.
#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f03_05_pg_concurrent_renew_vs_multi_row_cascade_revocations_zero_deadlock() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let srv = PgConcurrencyServer::spawn(&db_url, 20).await;
    let ws = unique_id("ws_alpha");

    let owner = srv
        .provision_actor(
            &unique_id("owner"),
            "CorrectHorseBatteryStaple99!",
            true,
            &unique_id("dev_owner"),
        )
        .await;
    srv.grant_role(&ws, &owner.user_id, WorkspaceRole::Owner)
        .await;

    // 3 lease holders (alice_a revoked via revoke_device_key, alice_b removed via
    // revoke_role_assignment, alice_c logged out via POST /v1/auth/logout) plus bob who
    // contends for renewals/acquisitions across all 12 resources in mixed order.
    let alice_dev_revoke = srv
        .provision_actor(
            &unique_id("alice_dev"),
            "CorrectHorseBatteryStaple99!",
            false,
            &unique_id("dev_alice_rev"),
        )
        .await;
    let alice_role_revoke = srv
        .provision_actor(
            &unique_id("alice_role"),
            "CorrectHorseBatteryStaple99!",
            false,
            &unique_id("dev_alice_role"),
        )
        .await;
    let alice_logout = srv
        .provision_actor(
            &unique_id("alice_logout"),
            "CorrectHorseBatteryStaple99!",
            false,
            &unique_id("dev_alice_out"),
        )
        .await;
    let bob = srv
        .provision_actor(
            &unique_id("bob"),
            "CorrectHorseBatteryStaple99!",
            false,
            &unique_id("dev_bob"),
        )
        .await;

    for actor in [&alice_dev_revoke, &alice_role_revoke, &alice_logout, &bob] {
        srv.grant_role(&ws, &actor.user_id, WorkspaceRole::Editor)
            .await;
    }

    // Create 12 resources; pre-acquire 4 leases each across the 3 alice actors (12 total).
    let mut resources = Vec::with_capacity(12);
    let now = srv.clock.now();
    for i in 0..12 {
        let res = format!("res_doc_{i:02}");
        srv.seed_resource(&ws, &res).await;
        let holder = match i % 3 {
            0 => &alice_dev_revoke,
            1 => &alice_role_revoke,
            _ => &alice_logout,
        };
        let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
        let (st, body) = send_dpop_http(
            &srv.client,
            &srv.base_url,
            Method::POST,
            &path,
            holder,
            None,
            br#"{"ttl_secs":120}"#.to_vec(),
            Some("application/json"),
            now,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "seed lease {res}: {body}");
        assert_eq!(body["acquired"], json!(true));
        resources.push(res);
    }

    // Bind sessions before concurrent cascade operations.
    let barrier = Arc::new(Barrier::new(12));
    let mut handles = Vec::with_capacity(12);

    // 8 concurrent renew/acquire tasks traversing the 12 resources in mixed forward/reverse order.
    for task_idx in 0..8 {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let ws = ws.clone();
        let mut res_order = resources.clone();
        if task_idx % 2 == 1 {
            res_order.reverse();
        }
        let actor = match task_idx % 4 {
            0 => alice_dev_revoke.clone(),
            1 => alice_role_revoke.clone(),
            2 => alice_logout.clone(),
            _ => bob.clone(),
        };
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            for res in &res_order {
                let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
                let (st, body) = send_dpop_http(
                    &client,
                    &base_url,
                    Method::POST,
                    &path,
                    &actor,
                    None,
                    br#"{"ttl_secs":120}"#.to_vec(),
                    Some("application/json"),
                    now,
                )
                .await;
                assert_no_deadlock_or_500(st, &body, &format!("T2-F03-05 renew task {task_idx}"));
                assert!(
                    matches!(
                        st,
                        StatusCode::OK | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                    ),
                    "unexpected status {st} in renew task {task_idx}: {body}"
                );
            }
        }));
    }

    // Task 9: revoke_device_key (HTTP POST /v1/devices/{dev}/revoke) authenticated as Global Admin
    // `owner` so Task 12's concurrent direct-store `kv.revoke_device_key` cannot invalidate Task 9's
    // own credentials before middleware completes while still racing the idempotent revocation.
    {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let owner = owner.clone();
        let target_device_id = alice_dev_revoke.device.device_id.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let path = format!("/v1/devices/{target_device_id}/revoke");
            let (st, body) = send_dpop_http(
                &client,
                &base_url,
                Method::POST,
                &path,
                &owner,
                Some(&owner.step_up_token),
                Vec::new(),
                None,
                now,
            )
            .await;
            assert_no_deadlock_or_500(st, &body, "T2-F03-05 revoke_device_key");
            assert_eq!(st, StatusCode::OK, "revoke_device_key failed: {body}");
        }));
    }

    // Task 10: revoke_role_assignment (HTTP POST /v1/policies/{ws}/roles/revoke)
    {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let owner = owner.clone();
        let target_uid = alice_role_revoke.user_id.clone();
        let ws = ws.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let path = format!("/v1/policies/{ws}/roles/revoke");
            let payload = serde_json::to_vec(&json!({ "user_id": target_uid })).unwrap();
            let (st, body) = send_dpop_http(
                &client,
                &base_url,
                Method::POST,
                &path,
                &owner,
                Some(&owner.step_up_token),
                payload,
                Some("application/json"),
                now,
            )
            .await;
            assert_no_deadlock_or_500(st, &body, "T2-F03-05 revoke_role_assignment");
            assert_eq!(st, StatusCode::OK, "revoke_role_assignment failed: {body}");
        }));
    }

    // Task 11: POST /v1/auth/logout (bound session device cascade release)
    {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let actor = alice_logout.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let resp = client
                .post(format!("{base_url}/v1/auth/logout"))
                .bearer_auth(&actor.access_token)
                .json(&json!({ "refresh_token": actor.refresh_token }))
                .send()
                .await
                .unwrap();
            let st = resp.status();
            let text = resp.text().await.unwrap();
            let body: Value =
                serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
            assert_no_deadlock_or_500(st, &body, "T2-F03-05 logout");
            assert_eq!(st, StatusCode::NO_CONTENT, "logout failed: {body}");
        }));
    }

    // Task 12: Direct store revoke_device_key idempotent re-check racing with HTTP traffic
    {
        let barrier = Arc::clone(&barrier);
        let kv = Arc::clone(&srv.key_vault);
        let dev_id = veil_core::DeviceId::new(&alice_dev_revoke.device.device_id).unwrap();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let res = kv.revoke_device_key(&dev_id, now).await;
            match res {
                Ok(_) => {}
                Err(err) => {
                    let msg = err.to_string();
                    assert!(
                        !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
                        "T2-F03-05 store revoke_device_key deadlock: {msg}"
                    );
                }
            }
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    let revoked_device_status: String =
        sqlx::query_scalar("SELECT status FROM device_public_keys WHERE device_id = $1")
            .bind(&alice_dev_revoke.device.device_id)
            .fetch_one(&srv.scoped_pool)
            .await
            .expect("query revoked device status");
    assert_eq!(
        revoked_device_status, "revoked",
        "device_public_keys.status must be 'revoked' for alice_dev_revoke post-race"
    );

    assert_post_race_db_invariants(
        &srv.scoped_pool,
        &[
            alice_dev_revoke.device.device_id.clone(),
            alice_logout.device.device_id.clone(),
        ],
        &[(ws.clone(), alice_role_revoke.user_id.clone())],
    )
    .await;

    srv.teardown().await;
}

/// `T3-05`: 32 concurrent barrier-synchronized tasks simultaneously running `POST` acquire/renew,
/// `DELETE` self/force-release, `GET` list, `POST /v1/auth/logout`, `revoke_device_key`, and
/// `revoke_role_assignment` across 6 shared resources.
/// Assert: 0 `40P01`, 0 HTTP `500`, and post-race DB invariants hold strictly.
#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_05_pg_32_task_full_mixed_workload_deadlock_and_invariant_stress() {
    let Some(db_url) = maybe_pg_database_url() else {
        return;
    };
    let srv = PgConcurrencyServer::spawn(&db_url, 36).await;
    let ws = unique_id("ws_alpha");

    let owner = srv
        .provision_actor(
            &unique_id("owner"),
            "CorrectHorseBatteryStaple99!",
            true,
            &unique_id("dev_owner"),
        )
        .await;
    srv.grant_role(&ws, &owner.user_id, WorkspaceRole::Owner)
        .await;

    let mut editors = Vec::with_capacity(8);
    for i in 0..8 {
        let ed = srv
            .provision_actor(
                &format!("ed_{i}_{}", Uuid::new_v4().simple()),
                "CorrectHorseBatteryStaple99!",
                false,
                &unique_id(&format!("dev_ed_{i}")),
            )
            .await;
        srv.grant_role(&ws, &ed.user_id, WorkspaceRole::Editor)
            .await;
        editors.push(ed);
    }

    // 6 shared resources
    let mut resources = Vec::with_capacity(6);
    for i in 0..6 {
        let res = format!("res_shared_{i}");
        srv.seed_resource(&ws, &res).await;
        resources.push(res);
    }

    // Seed initial leases for editors 5, 6, 7 so logout/revoke_device/revoke_role hit active rows.
    let now = srv.clock.now();
    for (idx, ed_idx) in [5usize, 6, 7].into_iter().enumerate() {
        for offset in 0..2 {
            let res = &resources[idx * 2 + offset];
            let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
            let (st, body) = send_dpop_http(
                &srv.client,
                &srv.base_url,
                Method::POST,
                &path,
                &editors[ed_idx],
                None,
                br#"{"ttl_secs":120}"#.to_vec(),
                Some("application/json"),
                now,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "seed lease: {body}");
            assert_eq!(body["acquired"], json!(true));
        }
    }

    let barrier = Arc::new(Barrier::new(32));
    let mut handles = Vec::with_capacity(32);

    // Tasks 0..14 (15 tasks): POST acquire/renew across the 6 shared resources
    for t in 0..15 {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let ws = ws.clone();
        let resources = resources.clone();
        let actor = editors[t % 5].clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            for step in 0..6 {
                let res = &resources[(t + step) % resources.len()];
                let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
                let (st, body) = send_dpop_http(
                    &client,
                    &base_url,
                    Method::POST,
                    &path,
                    &actor,
                    None,
                    br#"{"ttl_secs":90}"#.to_vec(),
                    Some("application/json"),
                    now,
                )
                .await;
                assert_no_deadlock_or_500(st, &body, &format!("T3-05 POST task {t}"));
                assert_eq!(st, StatusCode::OK, "T3-05 POST task {t} failed: {body}");
            }
        }));
    }

    // Tasks 15..20 (6 tasks): DELETE self-release
    for t in 15..21 {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let ws = ws.clone();
        let resources = resources.clone();
        let actor = editors[t % 5].clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            for step in 0..4 {
                let res = &resources[(t + step) % resources.len()];
                let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
                let (st, body) = send_dpop_http(
                    &client,
                    &base_url,
                    Method::DELETE,
                    &path,
                    &actor,
                    None,
                    Vec::new(),
                    None,
                    now,
                )
                .await;
                assert_no_deadlock_or_500(st, &body, &format!("T3-05 DELETE self task {t}"));
                assert_eq!(st, StatusCode::OK, "T3-05 DELETE self task {t}: {body}");
            }
        }));
    }

    // Tasks 21..24 (4 tasks): Owner DELETE ?force=true with step-up
    for t in 21..25 {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let ws = ws.clone();
        let resources = resources.clone();
        let owner = owner.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            for step in 0..3 {
                let res = &resources[(t + step) % resources.len()];
                let path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease?force=true");
                let (st, body) = send_dpop_http(
                    &client,
                    &base_url,
                    Method::DELETE,
                    &path,
                    &owner,
                    Some(&owner.step_up_token),
                    Vec::new(),
                    None,
                    now,
                )
                .await;
                assert_no_deadlock_or_500(st, &body, &format!("T3-05 DELETE force task {t}"));
                assert_eq!(st, StatusCode::OK, "T3-05 DELETE force task {t}: {body}");
            }
        }));
    }

    // Tasks 25..28 (4 tasks): GET workspace edit-leases list + single GET
    for t in 25..29 {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let ws = ws.clone();
        let resources = resources.clone();
        let actor = editors[t % 5].clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            for step in 0..4 {
                let list_path = format!("/v1/workspaces/{ws}/edit-leases");
                let (st, body) = send_dpop_http(
                    &client,
                    &base_url,
                    Method::GET,
                    &list_path,
                    &actor,
                    None,
                    Vec::new(),
                    None,
                    now,
                )
                .await;
                assert_no_deadlock_or_500(st, &body, &format!("T3-05 GET list task {t}"));
                assert_eq!(st, StatusCode::OK, "T3-05 GET list task {t}: {body}");
                assert!(
                    !body.to_string().contains("lease_token"),
                    "T3-05 GET list must never leak lease_token"
                );

                let res = &resources[(t + step) % resources.len()];
                let single_path = format!("/v1/workspaces/{ws}/resources/{res}/edit-lease");
                let (st2, body2) = send_dpop_http(
                    &client,
                    &base_url,
                    Method::GET,
                    &single_path,
                    &actor,
                    None,
                    Vec::new(),
                    None,
                    now,
                )
                .await;
                assert_no_deadlock_or_500(st2, &body2, &format!("T3-05 GET single task {t}"));
                assert_eq!(st2, StatusCode::OK, "T3-05 GET single task {t}: {body2}");
            }
        }));
    }

    // Task 29: POST /v1/auth/logout for editor[5]
    {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let actor = editors[5].clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let resp = client
                .post(format!("{base_url}/v1/auth/logout"))
                .bearer_auth(&actor.access_token)
                .json(&json!({ "refresh_token": actor.refresh_token }))
                .send()
                .await
                .unwrap();
            let st = resp.status();
            let text = resp.text().await.unwrap();
            let body: Value =
                serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
            assert_no_deadlock_or_500(st, &body, "T3-05 logout");
            assert_eq!(st, StatusCode::NO_CONTENT, "T3-05 logout failed: {body}");
        }));
    }

    // Task 30: revoke_device_key for editor[6]
    {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let actor = editors[6].clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let path = format!("/v1/devices/{}/revoke", actor.device.device_id);
            let (st, body) = send_dpop_http(
                &client,
                &base_url,
                Method::POST,
                &path,
                &actor,
                Some(&actor.step_up_token),
                Vec::new(),
                None,
                now,
            )
            .await;
            assert_no_deadlock_or_500(st, &body, "T3-05 revoke_device_key");
            assert_eq!(st, StatusCode::OK, "T3-05 revoke_device_key failed: {body}");
        }));
    }

    // Task 31: revoke_role_assignment for editor[7]
    {
        let barrier = Arc::clone(&barrier);
        let client = srv.client.clone();
        let base_url = srv.base_url.clone();
        let owner = owner.clone();
        let target_uid = editors[7].user_id.clone();
        let ws = ws.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let path = format!("/v1/policies/{ws}/roles/revoke");
            let payload = serde_json::to_vec(&json!({ "user_id": target_uid })).unwrap();
            let (st, body) = send_dpop_http(
                &client,
                &base_url,
                Method::POST,
                &path,
                &owner,
                Some(&owner.step_up_token),
                payload,
                Some("application/json"),
                now,
            )
            .await;
            assert_no_deadlock_or_500(st, &body, "T3-05 revoke_role_assignment");
            assert_eq!(
                st,
                StatusCode::OK,
                "T3-05 revoke_role_assignment failed: {body}"
            );
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    assert_post_race_db_invariants(
        &srv.scoped_pool,
        &[
            editors[5].device.device_id.clone(),
            editors[6].device.device_id.clone(),
        ],
        &[(ws.clone(), editors[7].user_id.clone())],
    )
    .await;

    srv.teardown().await;
}
