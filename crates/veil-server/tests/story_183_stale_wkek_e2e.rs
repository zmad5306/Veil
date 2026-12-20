//! Requirement-driven, opaque-box 4-tier E2E test suite for GitHub Story #183
//! (ADR-005 Story 2: Mandatory Stale-WKEK Epoch Enforcement, Atomic Roster-Complete
//! Rotation & Migration `0011`).
//!
//! Covers server features F1–F10 & F21 across 56 tests:
//! - **Tier 1 (23 tests):** Migration `0011` (5), all 4 atomic revocation stale transitions &
//!   telemetry (6), fail-closed `409 WKEK_EPOCH_STALE` gating + preserved reads + config +
//!   `OpenAPI` 3.1 sync (6), atomic roster-complete & strict-PQ rotation + Live PG parity (6).
//! - **Tier 2 (20 tests):** Boundary, negative, precedence, isolation, legacy-manifest, and
//!   Live PG parity edge cases (`T2-01`..`T2-20`).
//! - **Tier 3 (9 tests):** Pairwise cross-feature HTTP flows (`T3-01`..`T3-05`) + `Barrier`
//!   concurrency/deadlock-freedom & TOCTOU stress races (`T3-06`..`T3-09`, `InMemory` + Live PG).
//! - **Tier 4 (4 tests):** Real-world multi-actor end-to-end server workflows (`T4-01`..`T4-04`)
//!   exercising real `veil_core::crypto` wraps/unwraps, `DPoP` v3, and `verify_audit_chain`.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::{BTreeSet, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use rand::RngCore as _;
use rand::rngs::OsRng;
use reqwest::{Client, Method, Response, StatusCode};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row as _};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio::task::JoinHandle;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use veil_core::crypto::{
    CipherSuite, ClientKeyPair, Ed25519SigningKey, EnvelopeScope, HybridClientKeyPair,
    HybridPublicKey, KEY_ENVELOPE_VERSION, KeyWrapAlgorithm, MemoryLockPolicy, SecretBuffer,
    WorkspaceFileKeyEnvelope, WrapOptions, WrappedKeyEnvelope, X25519PublicKey, sha256_digest,
    unwrap_key_hybrid, wrap_key_hybrid_with_options, wrap_key_with_options,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768, DPOP_NONCE_LEN, build_device_self_pop_transcript,
    build_http_dpop_transcript, canonicalize_dpop_path_and_query, encode_b64url_nopad,
    format_dpop_proof_header,
};
use veil_core::storage::BlobId;
use veil_core::{
    CoreError, DeviceId, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, ResourceId, UserId,
    WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId,
};
use veil_server::auth::hash_password_argon2id;
use veil_server::store::{AccountRecord, SessionRecord};
use veil_server::{
    API_ROUTES, AccountRole, AccountStatus, AppState, Argon2Config, AtomicRoleAssignmentRequest,
    AtomicRoleRevocationRequest, AuditLogEntry, AuditStore, BOOTSTRAP_TOKEN_HEADER,
    CapabilityPublicKeyResponse, CapabilityVerifyingKey, Clock, DEVICE_ID_HEADER, DPOP_HEADER,
    DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture,
    DpopNonceStore, ExchangeSessionManager, ExchangeSessionStore, HardwareIsolationPosture,
    IdentityStore, InMemoryAuditStore, InMemoryDpopNonceStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore, OpaqueResourceRecord,
    PasswordRotation, PolicyStore, PostgresAuditStore, PostgresDpopNonceStore,
    PostgresExchangeSessionStore, PostgresIdentityStore, PostgresKeyVaultStore,
    PostgresPolicyStore, STEP_UP_HEADER, ServerConfig, ServerError, SessionCreationLimits,
    SignedCapabilityClaim, TestClock, WKEK_STALE_REASON_ACCOUNT_REVOKED,
    WKEK_STALE_REASON_DEVICE_REVOKED, WKEK_STALE_REASON_ENVELOPE_REVOKED,
    WKEK_STALE_REASON_MEMBER_ROLE_REVOKED, WkekEpochStatus, WorkspaceRole, WorkspaceRoleAssignment,
    WorkspaceWrappedDekRecord, WrappedEnvelopeStatus, WrappedKeyEnvelopeRecord, build_router,
    verify_audit_chain,
};

const TEST_BOOTSTRAP_TOKEN: &str = "story183-e2e-bootstrap-token-9f3a7c1d";
const MIGRATION_0011_SQL: &str =
    include_str!("../migrations/0011_stale_wkek_epoch_enforcement.sql");
const OPENAPI_SPEC_JSON: &str = include_str!("../../../docs/openapi/veil-server-v1.json");

// ===========================================================================
// Shared Opaque-Box HTTP, Crypto & Live PostgreSQL 16 Test Harness
// ===========================================================================

#[derive(Debug, Clone, Copy, Default)]
struct ServerOpts {
    require_device_pop: bool,
    require_pq_hybrid_kem: bool,
    enforce_stale_wkek_on_revocation: Option<bool>,
}

struct StaleWkekTestServer {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    identity_store: Arc<dyn IdentityStore>,
    key_vault: Arc<dyn KeyVaultStore>,
    audit_store: Arc<dyn AuditStore>,
    handle: JoinHandle<()>,
}

impl Drop for StaleWkekTestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Debug, Clone)]
struct Actor {
    username: String,
    password: String,
    user_id: String,
    #[allow(dead_code)]
    session_id: Uuid,
    access_token: String,
    #[allow(dead_code)]
    refresh_token: String,
    totp_secret: String,
    step_up_token: String,
}

struct ClassicalDevice {
    device_id: String,
    kp: ClientKeyPair,
}

struct PqDevice {
    device_id: String,
    kp: HybridClientKeyPair,
    dpop_sk: Option<Ed25519SigningKey>,
}

fn test_server_config(opts: ServerOpts) -> ServerConfig {
    let mut config = ServerConfig::from_lookup(|key| match key {
        "VEIL_TOTP_ENCRYPTION_KEY" => Some("44".repeat(32)),
        "VEIL_CAPABILITY_SIGNING_KEY" => Some("77".repeat(32)),
        "VEIL_ADMIN_BOOTSTRAP_TOKEN" => Some(TEST_BOOTSTRAP_TOKEN.to_owned()),
        "VEIL_REQUIRE_DEVICE_POP" => Some(
            if opts.require_device_pop {
                "true"
            } else {
                "false"
            }
            .to_owned(),
        ),
        "VEIL_REQUIRE_PQ_HYBRID_KEM" => Some(
            if opts.require_pq_hybrid_kem {
                "true"
            } else {
                "false"
            }
            .to_owned(),
        ),
        "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION" => opts
            .enforce_stale_wkek_on_revocation
            .map(|v| if v { "true" } else { "false" }.to_owned()),
        _ => None,
    })
    .unwrap();
    config.argon2 = Argon2Config::fast_for_tests();
    config.auth_rate_limit_max_requests = 1_000;
    config.access_token_ttl_secs = 3_600;
    config.refresh_token_ttl_secs = 7_200;
    config.step_up_ttl_secs = 600;
    config
}

fn generate_totp_code(secret_b32: &str, now: DateTime<Utc>) -> String {
    let secret = Secret::Encoded(secret_b32.to_owned()).to_bytes().unwrap();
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
    let unix_secs = u64::try_from(now.timestamp()).unwrap();
    totp.generate(unix_secs)
}

fn random_key_32() -> SecretBuffer {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    SecretBuffer::with_policy(raw, MemoryLockPolicy::NoLock).unwrap()
}

fn random_nonce_16() -> [u8; DPOP_NONCE_LEN] {
    let mut n = [0u8; DPOP_NONCE_LEN];
    OsRng.fill_bytes(&mut n);
    n
}

fn unique_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

fn build_classical_envelope_json(
    recipient_user_id: &str,
    recipient_device_id: &str,
    recipient_pk: &X25519PublicKey,
    key: &SecretBuffer,
    scope: EnvelopeScope,
    key_version: u32,
    aad_context: &[u8],
) -> Value {
    let wrapped = wrap_key_with_options(
        key,
        recipient_pk,
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            scope,
            key_version,
            aad: aad_context,
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (ct, tag) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    json!({
        "recipient_user_id": recipient_user_id,
        "recipient_device_id": recipient_device_id,
        "key_version": key_version,
        "wrap_algorithm": wrapped.algorithm.as_str(),
        "payload_cipher_suite": CipherSuite::Aes256Gcm.as_str(),
        "ephemeral_public_key_b64": BASE64_STANDARD.encode(&wrapped.ephemeral_public_key),
        "nonce_b64": BASE64_STANDARD.encode(&wrapped.nonce),
        "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
        "integrity_tag_b64": BASE64_STANDARD.encode(tag),
        "aad_context_b64": BASE64_STANDARD.encode(aad_context),
    })
}

fn build_pq_envelope_json(
    recipient_user_id: &str,
    recipient_device_id: &str,
    recipient_pk: &HybridPublicKey,
    key: &SecretBuffer,
    scope: EnvelopeScope,
    key_version: u32,
    aad_context: &[u8],
) -> Value {
    let wrapped = wrap_key_hybrid_with_options(
        key,
        recipient_pk,
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope,
            key_version,
            aad: aad_context,
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (ct, tag) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    json!({
        "recipient_user_id": recipient_user_id,
        "recipient_device_id": recipient_device_id,
        "key_version": key_version,
        "wrap_algorithm": wrapped.algorithm.as_str(),
        "payload_cipher_suite": CipherSuite::Aes256Gcm.as_str(),
        "ephemeral_public_key_b64": BASE64_STANDARD.encode(&wrapped.ephemeral_public_key),
        "kem_ciphertext_b64": BASE64_STANDARD.encode(wrapped.kem_ciphertext.as_ref().unwrap()),
        "nonce_b64": BASE64_STANDARD.encode(&wrapped.nonce),
        "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
        "integrity_tag_b64": BASE64_STANDARD.encode(tag),
        "aad_context_b64": BASE64_STANDARD.encode(aad_context),
    })
}

fn unwrap_pq_envelope_json(
    env_json: &Value,
    kp: &HybridClientKeyPair,
    scope: EnvelopeScope,
) -> SecretBuffer {
    let eph = BASE64_STANDARD
        .decode(env_json["ephemeral_public_key_b64"].as_str().unwrap())
        .unwrap();
    let kem_ct = BASE64_STANDARD
        .decode(env_json["kem_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    let nonce = BASE64_STANDARD
        .decode(env_json["nonce_b64"].as_str().unwrap())
        .unwrap();
    let mut combined_ct = BASE64_STANDARD
        .decode(env_json["wrapped_key_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    let tag = BASE64_STANDARD
        .decode(env_json["integrity_tag_b64"].as_str().unwrap())
        .unwrap();
    combined_ct.extend_from_slice(&tag);
    let aad = BASE64_STANDARD
        .decode(env_json["aad_context_b64"].as_str().unwrap())
        .unwrap();
    let key_version = u32::try_from(env_json["key_version"].as_u64().unwrap()).unwrap();

    let reconstructed = WrappedKeyEnvelope {
        envelope_version: KEY_ENVELOPE_VERSION,
        algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        scope,
        key_version,
        ephemeral_public_key: eph,
        kem_ciphertext: Some(kem_ct),
        nonce,
        wrapped_key_ciphertext: combined_ct,
    };
    unwrap_key_hybrid(&reconstructed, kp, &aad).unwrap()
}

fn build_team_pool_dek_json(
    workspace_id: &str,
    resource_id: &str,
    dek: &SecretBuffer,
    wkek: &SecretBuffer,
    wk_version: u32,
    file_key_version: u32,
) -> Value {
    let wrapped = WorkspaceFileKeyEnvelope::wrap(
        dek,
        wkek,
        workspace_id,
        resource_id,
        CipherSuite::Aes256Gcm,
        CipherSuite::Aes256Gcm,
        wk_version,
        file_key_version,
    )
    .unwrap();
    let (ct, tag) = wrapped.split_ciphertext_and_tag().unwrap();
    let aad = wrapped.canonical_aad();
    json!({
        "key_version": file_key_version,
        "wk_version": wk_version,
        "wrap_algorithm": CipherSuite::Aes256Gcm.as_str(),
        "payload_cipher_suite": CipherSuite::Aes256Gcm.as_str(),
        "nonce_b64": BASE64_STANDARD.encode(&wrapped.nonce),
        "wrapped_dek_ciphertext_b64": BASE64_STANDARD.encode(ct),
        "integrity_tag_b64": BASE64_STANDARD.encode(tag),
        "aad_context_b64": BASE64_STANDARD.encode(&aad),
    })
}

fn unwrap_team_pool_dek_json(
    dek_json: &Value,
    wkek: &SecretBuffer,
    workspace_id: &str,
    resource_id: &str,
) -> SecretBuffer {
    let nonce = BASE64_STANDARD
        .decode(dek_json["nonce_b64"].as_str().unwrap())
        .unwrap();
    let mut combined_ct = BASE64_STANDARD
        .decode(dek_json["wrapped_dek_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    let tag = BASE64_STANDARD
        .decode(dek_json["integrity_tag_b64"].as_str().unwrap())
        .unwrap();
    combined_ct.extend_from_slice(&tag);
    let wk_version = u32::try_from(dek_json["wk_version"].as_u64().unwrap()).unwrap();
    let file_key_version = u32::try_from(dek_json["key_version"].as_u64().unwrap()).unwrap();

    let env = WorkspaceFileKeyEnvelope {
        format_version: KEY_ENVELOPE_VERSION,
        workspace_id: workspace_id.to_owned(),
        resource_id: resource_id.to_owned(),
        wrap_cipher_suite: CipherSuite::Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        workspace_key_version: wk_version,
        file_key_version,
        nonce,
        wrapped_dek_ciphertext: combined_ct,
    };
    env.unwrap(wkek, workspace_id, resource_id, MemoryLockPolicy::NoLock)
        .unwrap()
}

fn extract_error_code(body: &Value) -> &str {
    body["error"]["code"].as_str().unwrap_or("")
}

fn extract_error_message(body: &Value) -> &str {
    body["error"]["message"].as_str().unwrap_or("")
}

impl StaleWkekTestServer {
    async fn spawn(opts: ServerOpts) -> Self {
        let config = test_server_config(opts);
        let clock = Arc::new(TestClock::new(
            Utc.with_ymd_and_hms(2026, 6, 15, 12, 0, 0)
                .single()
                .unwrap(),
        ));
        let identity_store: Arc<dyn IdentityStore> = Arc::new(InMemoryIdentityStore::new());
        let policy_store: Arc<dyn PolicyStore> = Arc::new(InMemoryPolicyStore::new());
        let key_vault: Arc<dyn KeyVaultStore> = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store: Arc<dyn AuditStore> = Arc::new(InMemoryAuditStore::new());
        let exchange_sessions: Arc<dyn ExchangeSessionStore> =
            Arc::new(ExchangeSessionManager::new());
        let dpop_nonces: Arc<dyn DpopNonceStore> =
            Arc::new(InMemoryDpopNonceStore::with_max_entries(4096));

        Self::spawn_with_components(
            config,
            clock,
            identity_store,
            policy_store,
            key_vault,
            audit_store,
            exchange_sessions,
            dpop_nonces,
        )
        .await
    }

    async fn spawn_postgres(pool: PgPool, opts: ServerOpts) -> Self {
        let config = test_server_config(opts);
        let clock = Arc::new(TestClock::new(
            Utc.with_ymd_and_hms(2026, 6, 15, 12, 0, 0)
                .single()
                .unwrap(),
        ));
        let identity_pg = Arc::new(PostgresIdentityStore::new(pool.clone()));
        identity_pg.migrate().await.unwrap();
        let identity_store: Arc<dyn IdentityStore> = identity_pg;
        let policy_store: Arc<dyn PolicyStore> = Arc::new(PostgresPolicyStore::new(pool.clone()));
        let key_vault: Arc<dyn KeyVaultStore> = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
        let audit_store: Arc<dyn AuditStore> = Arc::new(PostgresAuditStore::new(pool.clone()));
        let exchange_sessions: Arc<dyn ExchangeSessionStore> =
            Arc::new(PostgresExchangeSessionStore::new(pool.clone()));
        let dpop_nonces: Arc<dyn DpopNonceStore> = Arc::new(PostgresDpopNonceStore::new(pool));

        Self::spawn_with_components(
            config,
            clock,
            identity_store,
            policy_store,
            key_vault,
            audit_store,
            exchange_sessions,
            dpop_nonces,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_with_components(
        config: ServerConfig,
        clock: Arc<TestClock>,
        identity_store: Arc<dyn IdentityStore>,
        policy_store: Arc<dyn PolicyStore>,
        key_vault: Arc<dyn KeyVaultStore>,
        audit_store: Arc<dyn AuditStore>,
        exchange_sessions: Arc<dyn ExchangeSessionStore>,
        dpop_nonces: Arc<dyn DpopNonceStore>,
    ) -> Self {
        let state = AppState::with_all_stores_and_dpop(
            Arc::new(config),
            Arc::clone(&identity_store),
            Arc::clone(&policy_store),
            Arc::clone(&key_vault),
            Arc::clone(&audit_store),
            exchange_sessions,
            dpop_nonces,
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .unwrap();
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
            key_vault,
            audit_store,
            handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn provision_actor(&self, username: &str, password: &str, is_admin: bool) -> Actor {
        if is_admin {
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
        self.login_and_enroll_totp(username, password).await
    }

    /// Creates an isolated admin directly via `IdentityStore` (useful for repeatable
    /// live PostgreSQL runs where an initial admin may already exist in `veil_test`).
    async fn provision_isolated_admin(&self, username: &str, password: &str) -> Actor {
        let now = self.clock.now();
        let uid = UserId::new(unique_id("usr_admin")).unwrap();
        let pw_hash = hash_password_argon2id(password, Argon2Config::fast_for_tests()).unwrap();
        self.identity_store
            .create_account(AccountRecord {
                user_id: uid,
                username: username.to_ascii_lowercase(),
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
        self.login_and_enroll_totp(username, password).await
    }

    async fn login_and_enroll_totp(&self, username: &str, password: &str) -> Actor {
        let login_resp = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login: Value = login_resp.json().await.unwrap();
        let user_id = login["user_id"].as_str().unwrap().to_owned();
        let session_id = Uuid::parse_str(login["session_id"].as_str().unwrap()).unwrap();
        let access_token = login["access_token"].as_str().unwrap().to_owned();
        let refresh_token = login["refresh_token"].as_str().unwrap().to_owned();

        let enroll_resp = self
            .client
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access_token)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(enroll_resp.status(), StatusCode::OK);
        let enroll: Value = enroll_resp.json().await.unwrap();
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();
        let code = generate_totp_code(&totp_secret, self.clock.now());

        let confirm_resp = self
            .client
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm_resp.status(), StatusCode::OK);
        let confirm: Value = confirm_resp.json().await.unwrap();
        let step_up_token = confirm["step_up_token"].as_str().unwrap().to_owned();

        Actor {
            username: username.to_owned(),
            password: password.to_owned(),
            user_id,
            session_id,
            access_token,
            refresh_token,
            totp_secret,
            step_up_token,
        }
    }

    async fn login_additional_session(&self, actor: &Actor) -> Actor {
        let login_resp = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": actor.username, "password": actor.password }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login: Value = login_resp.json().await.unwrap();
        let access_token = login["access_token"].as_str().unwrap().to_owned();
        let refresh_token = login["refresh_token"].as_str().unwrap().to_owned();
        let session_id = Uuid::parse_str(login["session_id"].as_str().unwrap()).unwrap();
        self.clock.advance_secs(35);
        let code = generate_totp_code(&actor.totp_secret, self.clock.now());
        let verify_resp = self
            .client
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::OK);
        let verify: Value = verify_resp.json().await.unwrap();
        let step_up_token = verify["step_up_token"].as_str().unwrap().to_owned();
        Actor {
            username: actor.username.clone(),
            password: actor.password.clone(),
            user_id: actor.user_id.clone(),
            session_id,
            access_token,
            refresh_token,
            totp_secret: actor.totp_secret.clone(),
            step_up_token,
        }
    }

    async fn fresh_step_up(&self, actor: &mut Actor) {
        self.clock.advance_secs(35);
        let code = generate_totp_code(&actor.totp_secret, self.clock.now());
        let resp = self
            .client
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&actor.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        body["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut actor.step_up_token);
    }

    async fn enroll_classical_device(&self, actor: &Actor, device_id: &str) -> ClassicalDevice {
        let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let resp = self
            .client
            .post(self.url("/v1/devices/enroll"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "device_id": device_id,
                "public_key_b64": BASE64_STANDARD.encode(kp.public_key().as_bytes()),
                "label": format!("classic-{device_id}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "classical enroll failed: {}",
            resp.text().await.unwrap()
        );
        ClassicalDevice {
            device_id: device_id.to_owned(),
            kp,
        }
    }

    async fn enroll_pq_device(&self, actor: &Actor, device_id: &str) -> PqDevice {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let resp = self
            .client
            .post(self.url("/v1/devices/enroll"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "device_id": device_id,
                "algorithm": "x25519-mlkem768",
                "public_key_b64": BASE64_STANDARD.encode(kp.public_key().x25519.as_bytes()),
                "public_key_mlkem768_b64": BASE64_STANDARD.encode(kp.public_key().ml_kem_768.as_bytes()),
                "label": format!("pq-{device_id}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "pq enroll failed: {}",
            resp.text().await.unwrap()
        );
        PqDevice {
            device_id: device_id.to_owned(),
            kp,
            dpop_sk: None,
        }
    }

    async fn enroll_dpop_pq_device(&self, actor: &Actor, device_id: &str) -> PqDevice {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let dpk = dsk.verifying_key().unwrap();
        let ts = self.clock.now().timestamp();
        let nonce = random_nonce_16();
        let access_sha = sha256_digest(actor.access_token.as_bytes());
        let step_up_sha = sha256_digest(actor.step_up_token.as_bytes());
        let transcript = build_device_self_pop_transcript(
            &actor.user_id,
            device_id,
            DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
            kp.public_key().x25519.as_bytes(),
            kp.public_key().ml_kem_768.as_bytes(),
            dpk.as_bytes(),
            &access_sha,
            &step_up_sha,
            ts,
            &nonce,
        );
        let sig = dsk.sign(&transcript).unwrap();

        let resp = self
            .client
            .post(self.url("/v1/devices/enroll"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "device_id": device_id,
                "algorithm": "x25519-mlkem768",
                "public_key_b64": BASE64_STANDARD.encode(kp.public_key().x25519.as_bytes()),
                "public_key_mlkem768_b64": BASE64_STANDARD.encode(kp.public_key().ml_kem_768.as_bytes()),
                "public_key_ed25519_b64": BASE64_STANDARD.encode(dpk.as_bytes()),
                "device_self_pop_ts_unix_secs": ts,
                "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
                "device_self_pop_sig_b64": BASE64_STANDARD.encode(sig.as_bytes()),
                "label": format!("dpop-pq-{device_id}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "dpop pq enroll failed: {}",
            resp.text().await.unwrap()
        );
        PqDevice {
            device_id: device_id.to_owned(),
            kp,
            dpop_sk: Some(dsk),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_dpop_request(
        &self,
        method: Method,
        path: &str,
        query: Option<&str>,
        actor: &Actor,
        include_step_up: bool,
        device_id: &str,
        dsk: &Ed25519SigningKey,
        body: Option<&Value>,
    ) -> Response {
        let body_bytes = body
            .map(|v| serde_json::to_vec(v).unwrap())
            .unwrap_or_default();
        let canonical = canonicalize_dpop_path_and_query(path, query).unwrap();
        let ts = self.clock.now().timestamp();
        let nonce = random_nonce_16();
        let step_up_bytes = if include_step_up {
            actor.step_up_token.as_bytes()
        } else {
            b""
        };
        let transcript = build_http_dpop_transcript(
            method.as_str(),
            &canonical,
            device_id,
            &ts.to_string(),
            &encode_b64url_nopad(&nonce),
            actor.access_token.as_bytes(),
            step_up_bytes,
            &body_bytes,
        );
        let sig = dsk.sign(&transcript).unwrap();
        let dpop_hdr = format_dpop_proof_header(ts, &nonce, &sig).unwrap();
        let full_url = match query {
            Some(q) if !q.is_empty() => format!("{}{path}?{q}", self.base_url),
            _ => format!("{}{path}", self.base_url),
        };
        let mut req = self
            .client
            .request(method, full_url)
            .bearer_auth(&actor.access_token)
            .header(DEVICE_ID_HEADER, device_id)
            .header(DPOP_HEADER, dpop_hdr);
        if include_step_up {
            req = req.header(STEP_UP_HEADER, &actor.step_up_token);
        }
        if body.is_some() {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body_bytes);
        }
        req.send().await.unwrap()
    }

    async fn assign_role(&self, grantor: &Actor, ws: &str, user_id: &str, role: &str) {
        let resp = self
            .client
            .post(self.url(&format!("/v1/policies/{ws}/roles")))
            .bearer_auth(&grantor.access_token)
            .header(STEP_UP_HEADER, &grantor.step_up_token)
            .json(&json!({ "user_id": user_id, "role": role }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::CREATED,
            "assign_role failed: {}",
            resp.text().await.unwrap()
        );
    }

    async fn assign_resource_role(
        &self,
        grantor: &Actor,
        ws: &str,
        resource_id: &str,
        user_id: &str,
        role: &str,
    ) {
        let resp = self
            .client
            .post(self.url(&format!("/v1/policies/{ws}/roles")))
            .bearer_auth(&grantor.access_token)
            .header(STEP_UP_HEADER, &grantor.step_up_token)
            .json(&json!({
                "user_id": user_id,
                "role": role,
                "resource_id": resource_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::CREATED,
            "assign_resource_role failed: {}",
            resp.text().await.unwrap()
        );
    }

    async fn create_manifest(
        &self,
        actor: &Actor,
        ws: &str,
        manifest_resource_id: &str,
        caller_device_id: &str,
        blob_id: &str,
        envelopes: Vec<Value>,
    ) -> Response {
        self.client
            .post(self.url(&format!(
                "/v1/workspaces/{ws}/resources/{manifest_resource_id}/envelopes"
            )))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "current_blob_id": blob_id,
                "key_version": 1,
                "classification_tags": [],
                "device_id": caller_device_id,
                "envelopes": envelopes,
            }))
            .send()
            .await
            .unwrap()
    }

    async fn create_team_pool_doc(
        &self,
        actor: &Actor,
        ws: &str,
        resource_id: &str,
        caller_device_id: &str,
        blob_id: &str,
        dek_json: Value,
    ) -> Response {
        self.client
            .post(self.url(&format!(
                "/v1/workspaces/{ws}/resources/{resource_id}/envelopes"
            )))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "current_blob_id": blob_id,
                "key_version": 1,
                "classification_tags": [],
                "device_id": caller_device_id,
                "workspace_wrapped_dek": dek_json,
            }))
            .send()
            .await
            .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_team_pool_doc(
        &self,
        actor: &Actor,
        ws: &str,
        resource_id: &str,
        caller_device_id: &str,
        new_blob_id: &str,
        new_key_version: u32,
        expected_current_key_version: u32,
        dek_json: Value,
    ) -> Response {
        self.client
            .post(self.url("/v1/keys/rotate"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "workspace_id": ws,
                "resource_id": resource_id,
                "new_blob_id": new_blob_id,
                "new_key_version": new_key_version,
                "expected_current_key_version": expected_current_key_version,
                "device_id": caller_device_id,
                "workspace_wrapped_dek": dek_json,
            }))
            .send()
            .await
            .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_manifest(
        &self,
        actor: &Actor,
        ws: &str,
        manifest_resource_id: &str,
        caller_device_id: &str,
        new_blob_id: &str,
        new_key_version: u32,
        expected_current_key_version: u32,
        require_pq: Option<bool>,
        envelopes: Vec<Value>,
    ) -> Response {
        let mut payload = json!({
            "workspace_id": ws,
            "resource_id": manifest_resource_id,
            "new_blob_id": new_blob_id,
            "new_key_version": new_key_version,
            "expected_current_key_version": expected_current_key_version,
            "device_id": caller_device_id,
            "envelopes": envelopes,
        });
        if let Some(flag) = require_pq {
            payload["require_pq"] = json!(flag);
        }
        self.client
            .post(self.url("/v1/keys/rotate"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&payload)
            .send()
            .await
            .unwrap()
    }

    async fn share_envelopes(
        &self,
        actor: &Actor,
        ws: &str,
        resource_id: &str,
        caller_device_id: &str,
        envelopes: Vec<Value>,
    ) -> Response {
        self.client
            .post(self.url(&format!(
                "/v1/workspaces/{ws}/resources/{resource_id}/share"
            )))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&json!({
                "device_id": caller_device_id,
                "envelopes": envelopes,
            }))
            .send()
            .await
            .unwrap()
    }

    async fn get_envelopes(
        &self,
        actor: &Actor,
        ws: &str,
        resource_id: &str,
        device_id: &str,
        access_mode: Option<&str>,
    ) -> Response {
        let mut url =
            format!("/v1/keys/envelopes/{resource_id}?workspace_id={ws}&device_id={device_id}");
        if let Some(mode) = access_mode {
            url.push_str("&access_mode=");
            url.push_str(mode);
        }
        self.client
            .get(self.url(&url))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .send()
            .await
            .unwrap()
    }

    async fn retrieve_envelopes_ephemeral(
        &self,
        actor: &Actor,
        ws: &str,
        resource_id: &str,
        device_id: &str,
        access_mode: Option<&str>,
    ) -> Response {
        let mut sess_req = json!({
            "workspace_id": ws,
            "resource_id": resource_id,
            "device_id": device_id,
        });
        if let Some(mode) = access_mode {
            sess_req["access_mode"] = json!(mode);
        }
        let sess_resp = self
            .client
            .post(self.url("/v1/keys/exchange/session"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&sess_req)
            .send()
            .await
            .unwrap();
        assert_eq!(sess_resp.status(), StatusCode::CREATED);
        let sess_body: Value = sess_resp.json().await.unwrap();
        let exchange_session_id = sess_body["exchange_session_id"].as_str().unwrap();
        let retrieval_nonce = sess_body["retrieval_nonce"].as_str().unwrap();

        let mut ret_req = json!({
            "workspace_id": ws,
            "resource_id": resource_id,
            "device_id": device_id,
            "exchange_session_id": exchange_session_id,
            "retrieval_nonce": retrieval_nonce,
        });
        if let Some(mode) = access_mode {
            ret_req["access_mode"] = json!(mode);
        }
        self.client
            .post(self.url("/v1/keys/envelopes/retrieve"))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .json(&ret_req)
            .send()
            .await
            .unwrap()
    }

    async fn revoke_device(&self, actor: &Actor, device_id: &str) -> Response {
        self.client
            .post(self.url(&format!("/v1/devices/{device_id}/revoke")))
            .bearer_auth(&actor.access_token)
            .header(STEP_UP_HEADER, &actor.step_up_token)
            .send()
            .await
            .unwrap()
    }

    async fn fetch_capability_verifying_key(&self) -> CapabilityVerifyingKey {
        let resp = self
            .client
            .get(self.url("/v1/keys/capability-public-key"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let info: CapabilityPublicKeyResponse = resp.json().await.unwrap();
        CapabilityVerifyingKey::from_b64(&info.public_key_b64).unwrap()
    }

    async fn verify_full_audit_chain(&self) -> Vec<AuditLogEntry> {
        let entries = self.audit_store.list_audit_entries(None).await.unwrap();
        verify_audit_chain(&entries).unwrap();
        entries
    }
}

async fn connect_live_pg_pool(max_connections: u32) -> PgPool {
    let database_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .expect("set VEIL_TEST_DATABASE_URL to run live PostgreSQL tests");
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(&database_url)
        .await
        .unwrap();
    let identity = PostgresIdentityStore::new(pool.clone());
    identity.migrate().await.unwrap();
    pool
}

fn assert_no_pg_deadlock<T>(res: &Result<T, ServerError>, context: &str) {
    if let Err(ServerError::Internal(msg)) = res {
        assert!(
            !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
            "PostgreSQL deadlock detected in {context}: {msg}"
        );
    }
}

// ===========================================================================
// TIER 1 — Feature Coverage (23 Isolated Happy-Path Tests Across Areas A–D)
// ===========================================================================

// ---- Area A: Migration 0011 & Schema Constraints (F1) — 5 Tests ----

#[test]
fn t1_migration_0011_sql_structure_idempotent_single_statement_ddl() {
    assert!(
        !MIGRATION_0011_SQL.contains("DO $$") && !MIGRATION_0011_SQL.contains("$$"),
        "Migration 0011 must contain ZERO PL/pgSQL DO $$ blocks for split_sql_statements compatibility"
    );

    let stripped: String = MIGRATION_0011_SQL
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    let statements: Vec<&str> = stripped
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    assert_eq!(
        statements.len(),
        8,
        "ADR-005 §4.1 Migration 0011 must have exactly 8 standalone DDL statements; got: {statements:#?}"
    );
    assert!(MIGRATION_0011_SQL.contains("wkek_epoch_status TEXT NOT NULL DEFAULT 'active'"));
    assert!(MIGRATION_0011_SQL.contains("chk_opaque_resources_wkek_epoch_status"));
    assert!(MIGRATION_0011_SQL.contains("wkek_stale_reason"));
    assert!(MIGRATION_0011_SQL.contains("wkek_stale_since"));
    assert!(MIGRATION_0011_SQL.contains("chk_opaque_resources_wkek_stale_consistency"));
    assert!(MIGRATION_0011_SQL.contains("idx_opaque_resources_stale_wkek"));
    assert!(MIGRATION_0011_SQL.contains("wkek_epoch_status = 'stale'"));
    assert!(
        MIGRATION_0011_SQL.contains("res_workspace_manifest")
            && MIGRATION_0011_SQL.contains("__workspace_manifest__")
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_pg_migration_0011_registers_and_reapplies_idempotently() {
    let pool = connect_live_pg_pool(4).await;
    let identity = PostgresIdentityStore::new(pool.clone());

    // Re-apply migrate() a second time to verify full DDL idempotency.
    identity.migrate().await.unwrap();
    identity.migrate().await.unwrap();

    let name: String =
        sqlx::query_scalar("SELECT name FROM _veil_schema_migrations WHERE version = 11")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(name, "0011_stale_wkek_epoch_enforcement");

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _veil_schema_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        total >= 11,
        "expected >= 11 applied migrations, got {total}"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_pg_migration_0011_default_active_and_epoch_status_check_constraint() {
    let pool = connect_live_pg_pool(4).await;
    let now = Utc::now();
    let uid = unique_id("usr_m11_a3");
    let ws = unique_id("ws_m11_a3");
    let res = WORKSPACE_MANIFEST_RESOURCE_ID;

    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at)
         VALUES ($1, $2, 'hash', 'user', 'active', 1, $3, $3)",
    )
    .bind(&uid)
    .bind(format!("{uid}@veil.test"))
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    // Insert opaque_resources row omitting wkek_epoch_status/wkek_stale_reason/wkek_stale_since.
    sqlx::query(
        "INSERT INTO opaque_resources (workspace_id, resource_id, current_blob_id, current_key_version, classification_tags_json, created_by, created_at, updated_at)
         VALUES ($1, $2, $3, 1, '[]'::jsonb, $4, $5, $5)",
    )
    .bind(&ws)
    .bind(res)
    .bind(unique_id("blob"))
    .bind(&uid)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    let row = sqlx::query(
        "SELECT wkek_epoch_status, wkek_stale_reason, wkek_stale_since
         FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(&ws)
    .bind(res)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>("wkek_epoch_status"), "active");
    assert!(row.get::<Option<String>, _>("wkek_stale_reason").is_none());
    assert!(
        row.get::<Option<DateTime<Utc>>, _>("wkek_stale_since")
            .is_none()
    );

    // Invalid enum state must violate chk_opaque_resources_wkek_epoch_status (SQLSTATE 23514).
    let err = sqlx::query(
        "UPDATE opaque_resources SET wkek_epoch_status = 'invalid_state'
         WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(&ws)
    .bind(res)
    .execute(&pool)
    .await
    .unwrap_err();
    let db_err = err.as_database_error().unwrap();
    assert_eq!(db_err.code().as_deref(), Some("23514"));
    assert!(
        db_err
            .constraint()
            .is_some_and(|c| c == "chk_opaque_resources_wkek_epoch_status"),
        "expected chk_opaque_resources_wkek_epoch_status, got {:?}",
        db_err.constraint()
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_pg_migration_0011_stale_consistency_check_constraint() {
    let pool = connect_live_pg_pool(4).await;
    let now = Utc::now();
    let uid = unique_id("usr_m11_a4");
    let ws = unique_id("ws_m11_a4");
    let res = WORKSPACE_MANIFEST_RESOURCE_ID;

    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status, credentials_version, created_at, updated_at)
         VALUES ($1, $2, 'hash', 'user', 'active', 1, $3, $3)",
    )
    .bind(&uid)
    .bind(format!("{uid}@veil.test"))
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO opaque_resources (workspace_id, resource_id, current_blob_id, current_key_version, classification_tags_json, created_by, created_at, updated_at)
         VALUES ($1, $2, $3, 1, '[]'::jsonb, $4, $5, $5)",
    )
    .bind(&ws)
    .bind(res)
    .bind(unique_id("blob"))
    .bind(&uid)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    // 3 invalid consistency tuples must all fail with 23514 on chk_opaque_resources_wkek_stale_consistency.
    let invalid_cases = [
        ("active", Some("DEVICE_REVOKED"), Some(now)),
        ("stale", None, Some(now)),
        ("stale", Some("DEVICE_REVOKED"), None),
    ];
    for (status, reason, since) in invalid_cases {
        let err = sqlx::query(
            "UPDATE opaque_resources
             SET wkek_epoch_status = $1, wkek_stale_reason = $2, wkek_stale_since = $3
             WHERE workspace_id = $4 AND resource_id = $5",
        )
        .bind(status)
        .bind(reason)
        .bind(since)
        .bind(&ws)
        .bind(res)
        .execute(&pool)
        .await
        .unwrap_err();
        let db_err = err.as_database_error().unwrap();
        assert_eq!(db_err.code().as_deref(), Some("23514"));
        assert_eq!(
            db_err.constraint(),
            Some("chk_opaque_resources_wkek_stale_consistency")
        );
    }

    // Valid active -> stale -> active transitions must succeed cleanly.
    sqlx::query(
        "UPDATE opaque_resources
         SET wkek_epoch_status = 'stale', wkek_stale_reason = 'DEVICE_REVOKED', wkek_stale_since = $1
         WHERE workspace_id = $2 AND resource_id = $3",
    )
    .bind(now)
    .bind(&ws)
    .bind(res)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "UPDATE opaque_resources
         SET wkek_epoch_status = 'active', wkek_stale_reason = NULL, wkek_stale_since = NULL
         WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(&ws)
    .bind(res)
    .execute(&pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_pg_migration_0011_partial_stale_index_present_for_canonical_and_legacy_manifests() {
    let pool = connect_live_pg_pool(4).await;
    let indexdef: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes
         WHERE tablename = 'opaque_resources' AND indexname = 'idx_opaque_resources_stale_wkek'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    assert!(indexdef.contains("(workspace_id)"), "indexdef={indexdef}");
    assert!(
        indexdef.contains("wkek_epoch_status") && indexdef.contains("'stale'"),
        "indexdef={indexdef}"
    );
    assert!(
        indexdef.contains("res_workspace_manifest") && indexdef.contains("__workspace_manifest__"),
        "indexdef={indexdef}"
    );
}

// ---- Area B: All 4 Atomic Revocation Stale Transitions & Telemetry (F2–F5, F9) — 6 Tests ----

#[tokio::test]
async fn t1_device_revoke_marks_affected_workspace_stale_and_returns_telemetry() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_b1@veil.test", "AdminB1Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_b1@veil.test", "AliceB1Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_b1@veil.test", "BobB1Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_b1").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_b1").await;

    let ws = "ws_b1_device_revoke";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    let create_resp = srv
        .create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_manifest_b1_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_b1:manifest:alice:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_b1:manifest:bob:v1",
                ),
            ],
        )
        .await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    let revoke_resp = srv.revoke_device(&bob, &dev_b.device_id).await;
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let revoke_body: Value = revoke_resp.json().await.unwrap();
    assert_eq!(revoke_body["affected_stale_workspace_ids"], json!([ws]));

    let get_resp = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            Some("editable"),
        )
        .await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_body: Value = get_resp.json().await.unwrap();
    assert_eq!(get_body["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        get_body["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    let stale_since = get_body["wkek_stale_since"].as_str().unwrap();
    assert!(DateTime::parse_from_rfc3339(stale_since).is_ok());

    let entries = srv.verify_full_audit_chain().await;
    let has_stale_meta = entries.iter().any(|entry| {
        entry
            .metadata_json
            .get("affected_stale_workspace_ids")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(ws)))
    });
    assert!(
        has_stale_meta,
        "audit log must record affected_stale_workspace_ids on device revocation"
    );
}

#[tokio::test]
async fn t1_account_revoke_marks_all_user_workspaces_stale_and_returns_telemetry() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_b2@veil.test", "AdminB2Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_b2@veil.test", "AliceB2Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_b2@veil.test", "BobB2Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_b2").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_b2").await;

    for ws in ["ws_b2_b", "ws_b2_a"] {
        srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
        srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
        let wkek = random_key_32();
        let resp = srv
            .create_manifest(
                &alice,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a.device_id,
                &format!("blob_{ws}_v1"),
                vec![
                    build_pq_envelope_json(
                        &alice.user_id,
                        &dev_a.device_id,
                        dev_a.kp.public_key(),
                        &wkek,
                        EnvelopeScope::Workspace,
                        1,
                        format!("{ws}:alice:v1").as_bytes(),
                    ),
                    build_pq_envelope_json(
                        &bob.user_id,
                        &dev_b.device_id,
                        dev_b.kp.public_key(),
                        &wkek,
                        EnvelopeScope::Workspace,
                        1,
                        format!("{ws}:bob:v1").as_bytes(),
                    ),
                ],
            )
            .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    let revoke_resp = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{}/revoke", bob.user_id)))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let revoke_body: Value = revoke_resp.json().await.unwrap();
    assert_eq!(
        revoke_body["affected_stale_workspace_ids"],
        json!(["ws_b2_a", "ws_b2_b"])
    );

    for ws in ["ws_b2_a", "ws_b2_b"] {
        let get_body: Value = srv
            .get_envelopes(
                &alice,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a.device_id,
                Some("editable"),
            )
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(get_body["wkek_epoch_status"], json!("stale"));
        assert_eq!(
            get_body["wkek_stale_reason"],
            json!(WKEK_STALE_REASON_ACCOUNT_REVOKED)
        );
        assert!(get_body["wkek_stale_since"].as_str().is_some());
    }

    let _ = srv.verify_full_audit_chain().await;
}

#[tokio::test]
async fn t1_role_revoke_post_workspace_level_marks_manifest_stale() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_b3@veil.test", "AdminB3Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_b3@veil.test", "AliceB3Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_b3@veil.test", "BobB3Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_b3").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_b3").await;

    let ws = "ws_role_post";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_role_post_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_role_post:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_role_post:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let revoke_resp = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws}/roles/revoke")))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({ "user_id": bob.user_id, "workspace_only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let revoke_body: Value = revoke_resp.json().await.unwrap();
    assert_eq!(revoke_body["revoked"], json!(true));

    let get_body: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            Some("editable"),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_body["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        get_body["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_MEMBER_ROLE_REVOKED)
    );
    assert!(get_body["wkek_stale_since"].as_str().is_some());
}

#[tokio::test]
async fn t1_role_revoke_delete_workspace_level_marks_manifest_stale() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_b4@veil.test", "AdminB4Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_b4@veil.test", "AliceB4Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_b4@veil.test", "BobB4Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_b4").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_b4").await;

    let ws = "ws_role_del";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_role_del_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_role_del:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_role_del:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let revoke_resp = srv
        .client
        .delete(srv.url(&format!("/v1/policies/{ws}/roles/{}", bob.user_id)))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let revoke_body: Value = revoke_resp.json().await.unwrap();
    assert_eq!(revoke_body["revoked"], json!(true));

    let get_body: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            Some("editable"),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_body["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        get_body["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_MEMBER_ROLE_REVOKED)
    );
    assert!(get_body["wkek_stale_since"].as_str().is_some());
}

#[tokio::test]
async fn t1_manifest_envelope_revoke_marks_manifest_stale() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_b5@veil.test", "AdminB5Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_b5@veil.test", "AliceB5Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_b5@veil.test", "BobB5Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_b5").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_b5").await;

    let ws = "ws_env_rev";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_env_rev_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_env_rev:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_env_rev:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let revoke_resp = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": dev_a.device_id,
            "recipient_user_id": bob.user_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let revoke_body: Value = revoke_resp.json().await.unwrap();
    assert_eq!(revoke_body["revoked_envelopes"], json!(1));

    let get_body: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            Some("editable"),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_body["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        get_body["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_ENVELOPE_REVOKED)
    );
    assert!(get_body["wkek_stale_since"].as_str().is_some());
}

#[tokio::test]
async fn t1_active_workspace_manifest_reports_active_epoch_telemetry() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_b6@veil.test", "AdminB6Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_b6@veil.test", "AliceB6Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_b6@veil.test", "BobB6Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_b6").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_b6").await;
    let ws = "ws_active_b6";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_active_b6_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_active_b6:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_active_b6:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let get_body: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            Some("editable"),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_body["wkek_epoch_status"], json!("active"));
    assert!(get_body.get("wkek_stale_reason").is_none_or(Value::is_null));
    assert!(get_body.get("wkek_stale_since").is_none_or(Value::is_null));
}

// ---- Area C: Fail-Closed 409 WKEK_EPOCH_STALE Gating, Preserved Reads & OpenAPI (F7–F9) — 6 Tests ----

#[tokio::test]
async fn t1_stale_wkek_blocks_team_pool_document_create_with_409() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_c1@veil.test", "AdminC1Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_c1@veil.test", "AliceC1Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_c1@veil.test", "BobC1Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_c1").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_c1").await;
    let ws = "ws_c1_gate_create";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_c1_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c1:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c1:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&bob, &dev_b.device_id).await.status(),
        StatusCode::OK
    );

    let dek = random_key_32();
    let create_doc = srv
        .create_team_pool_doc(
            &alice,
            ws,
            "res_new_doc_c1",
            &dev_a.device_id,
            "blob_doc_c1",
            build_team_pool_dek_json(ws, "res_new_doc_c1", &dek, &wkek, 1, 1),
        )
        .await;
    assert_eq!(create_doc.status(), StatusCode::CONFLICT);
    let err_body: Value = create_doc.json().await.unwrap();
    assert_eq!(extract_error_code(&err_body), "WKEK_EPOCH_STALE");

    // Verify rejected resource was NOT persisted.
    let get_missing = srv
        .get_envelopes(&alice, ws, "res_new_doc_c1", &dev_a.device_id, None)
        .await;
    assert_eq!(get_missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn t1_stale_wkek_blocks_team_pool_document_rotate_with_409() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_c2@veil.test", "AdminC2Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_c2@veil.test", "AliceC2Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_c2@veil.test", "BobC2Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_c2").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_c2").await;
    let ws = "ws_c2_gate_rotate";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_c2_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c2:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c2:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let dek_v1 = random_key_32();
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_c2",
            &dev_a.device_id,
            "blob_doc_c2_v1",
            build_team_pool_dek_json(ws, "res_doc_c2", &dek_v1, &wkek, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    assert_eq!(
        srv.revoke_device(&bob, &dev_b.device_id).await.status(),
        StatusCode::OK
    );

    let dek_v2 = random_key_32();
    let rot_resp = srv
        .rotate_team_pool_doc(
            &alice,
            ws,
            "res_doc_c2",
            &dev_a.device_id,
            "blob_doc_c2_v2",
            2,
            1,
            build_team_pool_dek_json(ws, "res_doc_c2", &dek_v2, &wkek, 1, 2),
        )
        .await;
    assert_eq!(rot_resp.status(), StatusCode::CONFLICT);
    let err_body: Value = rot_resp.json().await.unwrap();
    assert_eq!(extract_error_code(&err_body), "WKEK_EPOCH_STALE");

    // Verify res_doc_c2 stayed at version 1.
    let get_doc: Value = srv
        .get_envelopes(&alice, ws, "res_doc_c2", &dev_a.device_id, None)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_doc["current_key_version"], json!(1));
}

#[tokio::test]
async fn t1_stale_wkek_blocks_manifest_share_with_409() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_c3@veil.test", "AdminC3Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_c3@veil.test", "AliceC3Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_c3@veil.test", "BobC3Pass!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_alice_c3_1").await;
    let dev_b1 = srv.enroll_pq_device(&bob, "dev_bob_c3_1").await;
    let ws = "ws_c3_gate_share";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_c3_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c3:a1:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c3:b1:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&bob, &dev_b1.device_id).await.status(),
        StatusCode::OK
    );

    let dev_a2 = srv.enroll_pq_device(&alice, "dev_alice_c3_2").await;
    let share_resp = srv
        .share_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a2.device_id,
                dev_a2.kp.public_key(),
                &wkek,
                EnvelopeScope::Workspace,
                1,
                b"ws_c3:a2:v1",
            )],
        )
        .await;
    assert_eq!(share_resp.status(), StatusCode::CONFLICT);
    let err_body: Value = share_resp.json().await.unwrap();
    assert_eq!(extract_error_code(&err_body), "WKEK_EPOCH_STALE");

    // Verify zero manifest envelopes were stored for dev_a2.
    let get_a2 = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a2.device_id,
            None,
        )
        .await;
    assert_eq!(get_a2.status(), StatusCode::OK);
    let get_a2_body: Value = get_a2.json().await.unwrap();
    assert!(
        get_a2_body["envelopes"].as_array().unwrap().is_empty(),
        "rejected manifest share must store zero envelopes for dev_a2, got: {get_a2_body}"
    );
}

#[tokio::test]
async fn t1_stale_wkek_preserves_get_and_ephemeral_retrieve_reads_with_telemetry() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_c4@veil.test", "AdminC4Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_c4@veil.test", "AliceC4Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_c4@veil.test", "BobC4Pass!26", false)
        .await;
    let carol = srv
        .provision_actor("carol_c4@veil.test", "CarolC4Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_c4").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_c4").await;
    let dev_c = srv.enroll_pq_device(&carol, "dev_carol_c4").await;
    let ws = "ws_c4_reads_preserved";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &carol.user_id, "editor").await;

    let wkek = random_key_32();
    let dek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_c4_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c4:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c4:b:v1",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c4:c:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_c4",
            &dev_a.device_id,
            "blob_doc_c4_v1",
            build_team_pool_dek_json(ws, "res_doc_c4", &dek, &wkek, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&bob, &dev_b.device_id).await.status(),
        StatusCode::OK
    );

    let cap_vk = srv.fetch_capability_verifying_key().await;

    for (actor, dev) in [(&alice, &dev_a), (&carol, &dev_c)] {
        // 1. GET manifest
        let get_m = srv
            .get_envelopes(
                actor,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev.device_id,
                None,
            )
            .await;
        assert_eq!(get_m.status(), StatusCode::OK);
        let get_m_body: Value = get_m.json().await.unwrap();
        assert_eq!(get_m_body["wkek_epoch_status"], json!("stale"));
        assert_eq!(
            get_m_body["wkek_stale_reason"],
            json!(WKEK_STALE_REASON_DEVICE_REVOKED)
        );
        assert!(get_m_body["wkek_stale_since"].as_str().is_some());
        let claim: SignedCapabilityClaim =
            serde_json::from_value(get_m_body["capability_claim"].clone()).unwrap();
        claim.verify(&cap_vk).unwrap();
        let unwrapped_wkek = unwrap_pq_envelope_json(
            &get_m_body["envelopes"][0],
            &dev.kp,
            EnvelopeScope::Workspace,
        );
        assert_eq!(
            unwrapped_wkek.try_as_slice().unwrap(),
            wkek.try_as_slice().unwrap()
        );

        // 2. Ephemeral POST /retrieve manifest
        let ret_m = srv
            .retrieve_envelopes_ephemeral(
                actor,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev.device_id,
                None,
            )
            .await;
        assert_eq!(ret_m.status(), StatusCode::OK);
        let ret_m_body: Value = ret_m.json().await.unwrap();
        assert_eq!(ret_m_body["wkek_epoch_status"], json!("stale"));
        let claim_m: SignedCapabilityClaim =
            serde_json::from_value(ret_m_body["capability_claim"].clone()).unwrap();
        claim_m.verify(&cap_vk).unwrap();

        // 3. GET team-pool doc
        let get_d = srv
            .get_envelopes(actor, ws, "res_doc_c4", &dev.device_id, None)
            .await;
        assert_eq!(get_d.status(), StatusCode::OK);
        let get_d_body: Value = get_d.json().await.unwrap();
        assert_eq!(get_d_body["wkek_epoch_status"], json!("stale"));
        assert_eq!(
            get_d_body["wkek_stale_reason"],
            json!(WKEK_STALE_REASON_DEVICE_REVOKED)
        );
        let unwrapped_dek = unwrap_team_pool_dek_json(
            &get_d_body["workspace_wrapped_dek"],
            &unwrapped_wkek,
            ws,
            "res_doc_c4",
        );
        assert_eq!(
            unwrapped_dek.try_as_slice().unwrap(),
            dek.try_as_slice().unwrap()
        );

        // 4. Ephemeral POST /retrieve team-pool doc
        let ret_d = srv
            .retrieve_envelopes_ephemeral(actor, ws, "res_doc_c4", &dev.device_id, None)
            .await;
        assert_eq!(ret_d.status(), StatusCode::OK);
        let ret_d_body: Value = ret_d.json().await.unwrap();
        assert_eq!(ret_d_body["wkek_epoch_status"], json!("stale"));
        let claim_d: SignedCapabilityClaim =
            serde_json::from_value(ret_d_body["capability_claim"].clone()).unwrap();
        claim_d.verify(&cap_vk).unwrap();
    }
}

#[test]
fn t1_config_enforce_stale_wkek_defaults_true_and_parses_explicit_booleans() {
    let base = |override_val: Option<&str>| {
        ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some("44".repeat(32)),
            "VEIL_CAPABILITY_SIGNING_KEY" => Some("77".repeat(32)),
            "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION" => override_val.map(str::to_owned),
            _ => None,
        })
        .unwrap()
    };

    let cfg_default = base(None);
    assert!(cfg_default.enforce_stale_wkek_on_revocation);
    assert!(format!("{cfg_default:?}").contains("enforce_stale_wkek_on_revocation"));

    let cfg_true = base(Some("true"));
    assert!(cfg_true.enforce_stale_wkek_on_revocation);

    let cfg_false = base(Some("false"));
    assert!(!cfg_false.enforce_stale_wkek_on_revocation);
}

#[tokio::test]
async fn t1_openapi_3_1_documents_story_183_schemas_and_409_error_contracts() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_JSON).unwrap();
    assert_eq!(spec["openapi"], json!("3.1.0"));

    // 1. Verify exact 1:1 API_ROUTES sync with OpenAPI paths.
    let paths = spec["paths"].as_object().unwrap();
    let mut spec_routes = BTreeSet::new();
    for (path, methods_val) in paths {
        for (method, _) in methods_val.as_object().unwrap() {
            if matches!(method.as_str(), "get" | "post" | "put" | "delete" | "patch") {
                spec_routes.insert((method.to_ascii_uppercase(), path.clone()));
            }
        }
    }
    let router_routes: BTreeSet<(String, String)> = API_ROUTES
        .iter()
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
    assert_eq!(spec_routes, router_routes);

    // 2. Recursively verify all local $ref targets resolve into components.schemas.
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    verify_openapi_local_refs(&spec, schemas);

    // 3. Verify Story #183 schemas & properties.
    let wkek_enum = &schemas["WkekEpochStatus"]["enum"];
    assert_eq!(*wkek_enum, json!(["active", "stale"]));

    let access_props = schemas["KeyEnvelopeAccessResponse"]["properties"]
        .as_object()
        .unwrap();
    assert!(access_props.contains_key("wkek_epoch_status"));
    assert!(access_props.contains_key("wkek_stale_reason"));
    assert_eq!(
        access_props["wkek_stale_since"]["format"],
        json!("date-time")
    );

    let rotate_props = schemas["KeyRotateRequest"]["properties"]
        .as_object()
        .unwrap();
    assert_eq!(rotate_props["require_pq"]["type"], json!("boolean"));

    let dev_rev_props = schemas["DeviceRevokeResponse"]["properties"]
        .as_object()
        .unwrap();
    assert!(dev_rev_props.contains_key("affected_stale_workspace_ids"));

    let acct_props = schemas["AccountStatusResponse"]["properties"]
        .as_object()
        .unwrap();
    assert!(acct_props.contains_key("affected_stale_workspace_ids"));

    // 4. Verify 409 error code documentation on gated & rotation endpoints.
    let env_409 = paths["/v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes"]["post"]
        ["responses"]["409"]["description"]
        .as_str()
        .unwrap();
    assert!(env_409.contains("WKEK_EPOCH_STALE"), "env_409={env_409}");

    let share_409 = paths["/v1/workspaces/{workspace_id}/resources/{resource_id}/share"]["post"]
        ["responses"]["409"]["description"]
        .as_str()
        .unwrap();
    assert!(
        share_409.contains("WKEK_EPOCH_STALE"),
        "share_409={share_409}"
    );

    let rot_409 = paths["/v1/keys/rotate"]["post"]["responses"]["409"]["description"]
        .as_str()
        .unwrap();
    for code in [
        "WKEK_EPOCH_STALE",
        "ROTATION_ROSTER_INCOMPLETE",
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
        "RECIPIENT_NOT_IN_WORKSPACE",
    ] {
        assert!(
            rot_409.contains(code),
            "rotate 409 missing {code}: {rot_409}"
        );
    }

    let admin_revoke_responses = paths["/v1/admin/accounts/{user_id}/revoke"]["post"]["responses"]
        .as_object()
        .unwrap();
    for code in ["403", "404", "409"] {
        assert!(
            admin_revoke_responses.contains_key(code),
            "POST /v1/admin/accounts/{{user_id}}/revoke missing OpenAPI response `{code}`"
        );
    }
    let admin_revoke_409 = admin_revoke_responses["409"]["description"]
        .as_str()
        .unwrap();
    assert!(
        admin_revoke_409.contains("CONCURRENT_WORKSPACE_CHURN"),
        "admin account revoke 409 missing CONCURRENT_WORKSPACE_CHURN: {admin_revoke_409}"
    );

    // 5. Cross-check live HTTP response fields against OpenAPI required/documented properties.
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_c6@veil.test", "AdminC6Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_c6@veil.test", "AliceC6Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_c6@veil.test", "BobC6Pass!26", false)
        .await;
    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_c6").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_c6").await;
    let ws = "ws_c6_openapi";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_c6_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c6:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_c6:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let rev_json: Value = srv
        .revoke_device(&bob, &dev_b.device_id)
        .await
        .json()
        .await
        .unwrap();
    for req_field in schemas["DeviceRevokeResponse"]["required"]
        .as_array()
        .unwrap()
    {
        let key = req_field.as_str().unwrap();
        assert!(
            rev_json.get(key).is_some(),
            "live DeviceRevokeResponse missing required OpenAPI field `{key}`"
        );
    }
    let get_json: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    for field in ["wkek_epoch_status", "wkek_stale_reason", "wkek_stale_since"] {
        assert!(
            get_json.get(field).is_some(),
            "live stale KeyEnvelopeAccessResponse missing `{field}`"
        );
    }
}

// ---- Area D: Atomic Roster-Complete & Strict-PQ Manifest Rotation + Postgres Parity (F10) — 6 Tests ----

#[tokio::test]
async fn t1_manifest_rotate_recovers_stale_to_active_and_unblocks_writes() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_d1@veil.test", "AdminD1Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_d1@veil.test", "AliceD1Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_d1@veil.test", "BobD1Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_d1").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_d1").await;
    let ws = "ws_d1_recover";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    let dek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_d1_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_d1:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"ws_d1:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_d1_existing",
            &dev_a.device_id,
            "blob_doc_d1_v1",
            build_team_pool_dek_json(ws, "res_doc_d1_existing", &dek_v1, &wkek_v1, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&bob, &dev_b.device_id).await.status(),
        StatusCode::OK
    );

    // Rotate manifest v1 -> v2 covering 100% of remaining active member devices (only dev_a).
    let wkek_v2 = random_key_32();
    let rot_resp = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_d1_m_v2",
            2,
            1,
            None,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"ws_d1:a:v2",
            )],
        )
        .await;
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot_body: Value = rot_resp.json().await.unwrap();
    assert_eq!(rot_body["current_key_version"], json!(2));

    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            Some("editable"),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("active"));
    assert!(get_m.get("wkek_stale_reason").is_none_or(Value::is_null));
    assert!(get_m.get("wkek_stale_since").is_none_or(Value::is_null));

    // Unblocked writes: team-pool create, team-pool rotate, and manifest /share all succeed.
    let dek_new = random_key_32();
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_d1_new",
            &dev_a.device_id,
            "blob_doc_d1_new_v1",
            build_team_pool_dek_json(ws, "res_doc_d1_new", &dek_new, &wkek_v2, 2, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let dek_v2 = random_key_32();
    assert_eq!(
        srv.rotate_team_pool_doc(
            &alice,
            ws,
            "res_doc_d1_existing",
            &dev_a.device_id,
            "blob_doc_d1_v2",
            2,
            1,
            build_team_pool_dek_json(ws, "res_doc_d1_existing", &dek_v2, &wkek_v2, 2, 2),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let dev_a2 = srv.enroll_pq_device(&alice, "dev_alice_d1_2").await;
    assert_eq!(
        srv.share_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a2.device_id,
                dev_a2.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"ws_d1:a2:v2",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn t1_manifest_rotate_multi_member_multi_device_100_percent_roster() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_d2@veil.test", "AdminD2Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_d2@veil.test", "AliceD2Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_d2@veil.test", "BobD2Pass!26", false)
        .await;
    let carol = srv
        .provision_actor("carol_d2@veil.test", "CarolD2Pass!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_a1_d2").await;
    let dev_a2 = srv.enroll_pq_device(&alice, "dev_a2_d2").await;
    let dev_b1 = srv.enroll_pq_device(&bob, "dev_b1_d2").await;
    let dev_b2 = srv.enroll_pq_device(&bob, "dev_b2_d2").await;
    let dev_c1 = srv.enroll_pq_device(&carol, "dev_c1_d2").await;
    let dev_c_rev = srv.enroll_pq_device(&carol, "dev_c_rev_d2").await;

    let ws = "ws_d2_multi_dev";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &carol.user_id, "viewer").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_d2_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"d2:a1:v1",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c_rev.device_id,
                    dev_c_rev.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"d2:crev:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&carol, &dev_c_rev.device_id)
            .await
            .status(),
        StatusCode::OK
    );

    let wkek_v2 = random_key_32();
    let rot_resp = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_d2_m_v2",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"d2:a1:v2",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"d2:a2:v2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"d2:b1:v2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b2.device_id,
                    dev_b2.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"d2:b2:v2",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c1.device_id,
                    dev_c1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"d2:c1:v2",
                ),
            ],
        )
        .await;
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot_body: Value = rot_resp.json().await.unwrap();
    assert_eq!(rot_body["stored_new_envelopes"], json!(5));

    for (actor, dev) in [
        (&alice, &dev_a1),
        (&alice, &dev_a2),
        (&bob, &dev_b1),
        (&bob, &dev_b2),
        (&carol, &dev_c1),
    ] {
        let resp = srv
            .get_envelopes(
                actor,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev.device_id,
                None,
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        let unwrapped =
            unwrap_pq_envelope_json(&body["envelopes"][0], &dev.kp, EnvelopeScope::Workspace);
        assert_eq!(
            unwrapped.try_as_slice().unwrap(),
            wkek_v2.try_as_slice().unwrap()
        );
    }

    // Revoked device gets 403.
    let rev_get = srv
        .get_envelopes(
            &carol,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_c_rev.device_id,
            None,
        )
        .await;
    assert_eq!(rev_get.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn t1_manifest_rotate_with_request_require_pq_true_succeeds_for_pq_fleet() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_pq_hybrid_kem: false,
        ..ServerOpts::default()
    })
    .await;
    let admin = srv
        .provision_actor("admin_d3@veil.test", "AdminD3Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_d3@veil.test", "AliceD3Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_d3@veil.test", "BobD3Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_d3").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_d3").await;
    let ws = "ws_d3_req_pq";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_d3_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"d3:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"d3:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let wkek_v2 = random_key_32();
    let rot = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_d3_v2",
            2,
            1,
            Some(true),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"d3:a:v2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"d3:b:v2",
                ),
            ],
        )
        .await;
    assert_eq!(rot.status(), StatusCode::OK);

    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("active"));
    assert_eq!(get_m["all_active_envelopes_pq_hybrid"], json!(true));
}

#[tokio::test]
async fn t1_manifest_rotate_under_server_require_pq_hybrid_kem_true_succeeds_for_pq_fleet() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_pq_hybrid_kem: true,
        ..ServerOpts::default()
    })
    .await;
    let admin = srv
        .provision_actor("admin_d4@veil.test", "AdminD4Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_d4@veil.test", "AliceD4Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_d4@veil.test", "BobD4Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_d4").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_d4").await;
    let ws = "ws_d4_srv_pq";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_d4_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"d4:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"d4:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&bob, &dev_b.device_id).await.status(),
        StatusCode::OK
    );

    let wkek_v2 = random_key_32();
    let rot = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_d4_v2",
            2,
            1,
            None, // omitted: server flag enforces strict PQ
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"d4:a:v2",
            )],
        )
        .await;
    assert_eq!(rot.status(), StatusCode::OK);

    let dek = random_key_32();
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_d4",
            &dev_a.device_id,
            "blob_doc_d4_v1",
            build_team_pool_dek_json(ws, "res_doc_d4", &dek, &wkek_v2, 2, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_pg_all_four_revocations_gating_and_roster_rotation_parity() {
    let pool = connect_live_pg_pool(16).await;
    let srv = StaleWkekTestServer::spawn_postgres(pool, ServerOpts::default()).await;

    let admin = srv
        .provision_isolated_admin(
            &format!("{}@veil.test", unique_id("adm_d5")),
            "AdminD5Pass!26",
        )
        .await;
    let alice = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("alice_d5")),
            "AliceD5Pass!26",
            false,
        )
        .await;
    let bob = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("bob_d5")),
            "BobD5Pass!26",
            false,
        )
        .await;
    let carol = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("carol_d5")),
            "CarolD5Pass!26",
            false,
        )
        .await;
    let dave = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("dave_d5")),
            "DaveD5Pass!26",
            false,
        )
        .await;
    let outsider = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("out_d5")),
            "OutD5Pass!26",
            false,
        )
        .await;

    let dev_a = srv.enroll_pq_device(&alice, &unique_id("dev_a_d5")).await;
    let dev_b = srv.enroll_pq_device(&bob, &unique_id("dev_b_d5")).await;
    let dev_c = srv.enroll_pq_device(&carol, &unique_id("dev_c_d5")).await;
    let dev_d_classic = srv
        .enroll_classical_device(&dave, &unique_id("dev_d_d5"))
        .await;
    let dev_out = srv
        .enroll_pq_device(&outsider, &unique_id("dev_o_d5"))
        .await;

    // 1. DEVICE_REVOKED + 409 WKEK_EPOCH_STALE gating + preserved reads + roster/strict-PQ/non-member 409 + recovery
    let ws1 = unique_id("ws_pg_d5_1");
    srv.assign_role(&admin, &ws1, &alice.user_id, "owner").await;
    srv.assign_role(&admin, &ws1, &bob.user_id, "editor").await;
    srv.assign_role(&admin, &ws1, &carol.user_id, "editor")
        .await;
    srv.assign_role(&admin, &ws1, &dave.user_id, "viewer").await;

    let wkek1 = random_key_32();
    let dek1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            &ws1,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_m1"),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5:b:v1",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5:c:v1",
                ),
                build_classical_envelope_json(
                    &dave.user_id,
                    &dev_d_classic.device_id,
                    dev_d_classic.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5:d:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            &ws1,
            "res_pg_doc1",
            &dev_a.device_id,
            &unique_id("blob_d1"),
            build_team_pool_dek_json(&ws1, "res_pg_doc1", &dek1, &wkek1, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let rev_b: Value = srv
        .revoke_device(&bob, &dev_b.device_id)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(rev_b["affected_stale_workspace_ids"], json!([ws1]));

    // Stale gates team-pool create, team-pool rotate, and manifest share.
    let create_blocked = srv
        .create_team_pool_doc(
            &alice,
            &ws1,
            "res_pg_blocked",
            &dev_a.device_id,
            &unique_id("blob_blk"),
            build_team_pool_dek_json(&ws1, "res_pg_blocked", &random_key_32(), &wkek1, 1, 1),
        )
        .await;
    assert_eq!(create_blocked.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&create_blocked.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    let rot_doc_blocked = srv
        .rotate_team_pool_doc(
            &alice,
            &ws1,
            "res_pg_doc1",
            &dev_a.device_id,
            &unique_id("blob_rot_blk"),
            2,
            1,
            build_team_pool_dek_json(&ws1, "res_pg_doc1", &random_key_32(), &wkek1, 1, 2),
        )
        .await;
    assert_eq!(rot_doc_blocked.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&rot_doc_blocked.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    let dev_a2 = srv.enroll_pq_device(&alice, &unique_id("dev_a2_d5")).await;
    let share_blocked = srv
        .share_envelopes(
            &alice,
            &ws1,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a2.device_id,
                dev_a2.kp.public_key(),
                &wkek1,
                EnvelopeScope::Workspace,
                1,
                b"pg_d5:a2:v1",
            )],
        )
        .await;
    assert_eq!(share_blocked.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&share_blocked.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    // Reads remain preserved with stale telemetry.
    let get_m: Value = srv
        .get_envelopes(
            &alice,
            &ws1,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        get_m["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );

    // Non-member -> 409 RECIPIENT_NOT_IN_WORKSPACE
    let wkek2 = random_key_32();
    let bad_non_member = srv
        .rotate_manifest(
            &alice,
            &ws1,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_m2"),
            2,
            1,
            None,
            vec![build_pq_envelope_json(
                &outsider.user_id,
                &dev_out.device_id,
                dev_out.kp.public_key(),
                &wkek2,
                EnvelopeScope::Workspace,
                2,
                b"pg_d5:o:v2",
            )],
        )
        .await;
    assert_eq!(bad_non_member.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&bad_non_member.json::<Value>().await.unwrap()),
        "RECIPIENT_NOT_IN_WORKSPACE"
    );

    // Strict PQ blocked by Dave's classical device -> 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION
    let bad_pq = srv
        .rotate_manifest(
            &alice,
            &ws1,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_m2"),
            2,
            1,
            Some(true),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:a:v2",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:a2:v2",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:c:v2",
                ),
            ],
        )
        .await;
    assert_eq!(bad_pq.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&bad_pq.json::<Value>().await.unwrap()),
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );

    // Incomplete roster (omitting dev_a2) -> 409 ROTATION_ROSTER_INCOMPLETE
    let bad_incomplete = srv
        .rotate_manifest(
            &alice,
            &ws1,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_m2"),
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:a:v2",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:c:v2",
                ),
                build_classical_envelope_json(
                    &dave.user_id,
                    &dev_d_classic.device_id,
                    dev_d_classic.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:d:v2",
                ),
            ],
        )
        .await;
    assert_eq!(bad_incomplete.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&bad_incomplete.json::<Value>().await.unwrap()),
        "ROTATION_ROSTER_INCOMPLETE"
    );

    // Complete 100% roster succeeds and recovers stale -> active.
    let ok_rot = srv
        .rotate_manifest(
            &alice,
            &ws1,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_m2_ok"),
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:a:v2",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:a2:v2",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:c:v2",
                ),
                build_classical_envelope_json(
                    &dave.user_id,
                    &dev_d_classic.device_id,
                    dev_d_classic.kp.public_key(),
                    &wkek2,
                    EnvelopeScope::Workspace,
                    2,
                    b"pg_d5:d:v2",
                ),
            ],
        )
        .await;
    assert_eq!(ok_rot.status(), StatusCode::OK);
    let get_active: Value = srv
        .get_envelopes(
            &alice,
            &ws1,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_active["wkek_epoch_status"], json!("active"));

    // 2. MEMBER_ROLE_REVOKED on ws2
    let ws2 = unique_id("ws_pg_d5_2");
    srv.assign_role(&admin, &ws2, &alice.user_id, "owner").await;
    srv.assign_role(&admin, &ws2, &carol.user_id, "editor")
        .await;
    assert_eq!(
        srv.create_manifest(
            &alice,
            &ws2,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_ws2"),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5_2:a:v1",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5_2:c:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/policies/{ws2}/roles/revoke")))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "user_id": carol.user_id, "workspace_only": true }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let ws2_get: Value = srv
        .get_envelopes(
            &alice,
            &ws2,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        ws2_get["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_MEMBER_ROLE_REVOKED)
    );

    // 3. ENVELOPE_REVOKED on ws3
    let ws3 = unique_id("ws_pg_d5_3");
    srv.assign_role(&admin, &ws3, &alice.user_id, "owner").await;
    srv.assign_role(&admin, &ws3, &carol.user_id, "editor")
        .await;
    assert_eq!(
        srv.create_manifest(
            &alice,
            &ws3,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_ws3"),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5_3:a:v1",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5_3:c:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws3}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "device_id": dev_a.device_id, "recipient_user_id": carol.user_id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let ws3_get: Value = srv
        .get_envelopes(
            &alice,
            &ws3,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        ws3_get["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_ENVELOPE_REVOKED)
    );

    // 4. ACCOUNT_REVOKED on ws4
    let ws4 = unique_id("ws_pg_d5_4");
    srv.assign_role(&admin, &ws4, &alice.user_id, "owner").await;
    srv.assign_role(&admin, &ws4, &dave.user_id, "viewer").await;
    assert_eq!(
        srv.create_manifest(
            &alice,
            &ws4,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_ws4"),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5_4:a:v1",
                ),
                build_classical_envelope_json(
                    &dave.user_id,
                    &dev_d_classic.device_id,
                    dev_d_classic.kp.public_key(),
                    &wkek1,
                    EnvelopeScope::Workspace,
                    1,
                    b"pg_d5_4:d:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let acct_rev: Value = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{}/revoke", dave.user_id)))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let affected = acct_rev["affected_stale_workspace_ids"].as_array().unwrap();
    assert!(affected.iter().any(|v| v.as_str() == Some(ws4.as_str())));
    let ws4_get: Value = srv
        .get_envelopes(
            &alice,
            &ws4,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        ws4_get["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_ACCOUNT_REVOKED)
    );
}

#[tokio::test]
async fn t1_non_manifest_per_device_document_create_and_rotate_unaffected_by_stale_wkek() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_d6@veil.test", "AdminD6Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_d6@veil.test", "AliceD6Pass!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_d6@veil.test", "BobD6Pass!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_alice_d6").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_bob_d6").await;
    let ws = "ws_d6_restricted";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_d6_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"d6:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"d6:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&bob, &dev_b.device_id).await.status(),
        StatusCode::OK
    );

    // Per-device restricted document create (NOT team-pool workspace_wrapped_dek) succeeds while stale.
    let dek_v1 = random_key_32();
    let create_restricted = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws}/resources/res_restricted_d6/envelopes"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "current_blob_id": "blob_restricted_d6_v1",
            "key_version": 1,
            "classification_tags": ["tier:restricted"],
            "device_id": dev_a.device_id,
            "envelopes": [build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &dek_v1,
                EnvelopeScope::File,
                1,
                b"d6:res:a:v1",
            )],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_restricted.status(), StatusCode::CREATED);

    // Per-device restricted document rotate also succeeds while stale.
    let dek_v2 = random_key_32();
    let rot_restricted = srv
        .client
        .post(srv.url("/v1/keys/rotate"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": "res_restricted_d6",
            "new_blob_id": "blob_restricted_d6_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &dek_v2,
                EnvelopeScope::File,
                2,
                b"d6:res:a:v2",
            )],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_restricted.status(), StatusCode::OK);
}

// ===========================================================================
// TIER 2 — Boundary & Corner Cases (20 Negative & Edge-Case Tests)
// ===========================================================================

#[tokio::test]
async fn t2_revoke_device_with_previously_revoked_same_epoch_manifest_envelope_still_marks_stale() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t201@veil.test", "AdminT201!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t201@veil.test", "AliceT201!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t201@veil.test", "BobPassT201!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t201").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t201").await;

    let ws_same = "ws_t201_same_epoch";
    let ws_old = "ws_t201_prior_epoch";

    for ws in [ws_same, ws_old] {
        srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
        srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
        let wkek = random_key_32();
        assert_eq!(
            srv.create_manifest(
                &alice,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a.device_id,
                &format!("blob_{ws}_v1"),
                vec![
                    build_pq_envelope_json(
                        &alice.user_id,
                        &dev_a.device_id,
                        dev_a.kp.public_key(),
                        &wkek,
                        EnvelopeScope::Workspace,
                        1,
                        format!("{ws}:a:v1").as_bytes(),
                    ),
                    build_pq_envelope_json(
                        &bob.user_id,
                        &dev_b.device_id,
                        dev_b.kp.public_key(),
                        &wkek,
                        EnvelopeScope::Workspace,
                        1,
                        format!("{ws}:b:v1").as_bytes(),
                    ),
                ],
            )
            .await
            .status(),
            StatusCode::CREATED
        );
    }

    // On ws_same: revoke Bob's manifest v1 envelope directly (so Bob holds a REVOKED envelope at current_key_version=1).
    let env_rev = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws_same}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": dev_a.device_id,
            "recipient_device_id": dev_b.device_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(env_rev.status(), StatusCode::OK);

    // On ws_old: revoke Bob's workspace role and rotate manifest v1 -> v2 covering only Alice
    // so Bob ONLY has a historical v1 envelope (key_version=1 < current_key_version=2) and ws_old is active.
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/policies/{ws_old}/roles/revoke")))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "user_id": bob.user_id, "workspace_only": true }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let wkek_v2 = random_key_32();
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws_old,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_ws_old_v2",
            2,
            1,
            None,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"ws_old:a:v2",
            )],
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Revoke Bob's device: must report ws_same (previously-revoked same-epoch envelope)
    // and MUST NOT report or stale ws_old (historical v1 < current_key_version=2).
    let rev_body: Value = srv
        .revoke_device(&bob, &dev_b.device_id)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(rev_body["affected_stale_workspace_ids"], json!([ws_same]));

    let same_m: Value = srv
        .get_envelopes(
            &alice,
            ws_same,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(same_m["wkek_epoch_status"], json!("stale"));

    let old_m: Value = srv
        .get_envelopes(
            &alice,
            ws_old,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(old_m["wkek_epoch_status"], json!("active"));
}

#[tokio::test]
async fn t2_revoke_all_user_keys_same_epoch_previously_revoked_vs_prior_epoch() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t202@veil.test", "AdminT202!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t202@veil.test", "AliceT202!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t202@veil.test", "BobPassT202!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t202").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t202").await;

    let ws_same = "ws_t202_same";
    let ws_old = "ws_t202_old";
    for ws in [ws_same, ws_old] {
        srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
        srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
        let wkek = random_key_32();
        assert_eq!(
            srv.create_manifest(
                &alice,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a.device_id,
                &format!("blob_{ws}_v1"),
                vec![
                    build_pq_envelope_json(
                        &alice.user_id,
                        &dev_a.device_id,
                        dev_a.kp.public_key(),
                        &wkek,
                        EnvelopeScope::Workspace,
                        1,
                        format!("{ws}:a:v1").as_bytes(),
                    ),
                    build_pq_envelope_json(
                        &bob.user_id,
                        &dev_b.device_id,
                        dev_b.kp.public_key(),
                        &wkek,
                        EnvelopeScope::Workspace,
                        1,
                        format!("{ws}:b:v1").as_bytes(),
                    ),
                ],
            )
            .await
            .status(),
            StatusCode::CREATED
        );
    }

    // Revoke Bob's manifest envelope in ws_same (remains at v1).
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws_same}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "device_id": dev_a.device_id, "recipient_user_id": bob.user_id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Revoke Bob from ws_old and rotate ws_old to v2 active.
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/policies/{ws_old}/roles/revoke")))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "user_id": bob.user_id, "workspace_only": true }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let wkek_v2 = random_key_32();
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws_old,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t202_old_v2",
            2,
            1,
            None,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"t202_old:a:v2",
            )],
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Admin revokes Bob's account (revoke_all_user_keys).
    let rev_acct = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{}/revoke", bob.user_id)))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_acct.status(), StatusCode::OK);
    let body: Value = rev_acct.json().await.unwrap();
    assert_eq!(body["affected_stale_workspace_ids"], json!([ws_same]));

    let same_m: Value = srv
        .get_envelopes(
            &alice,
            ws_same,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(same_m["wkek_epoch_status"], json!("stale"));

    let old_m: Value = srv
        .get_envelopes(
            &alice,
            ws_old,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(old_m["wkek_epoch_status"], json!("active"));
}

#[tokio::test]
async fn t2_manifest_revoke_envelopes_matching_zero_active_does_not_mark_stale() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t203@veil.test", "AdminT203!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t203@veil.test", "AliceT203!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t203@veil.test", "BobPassT203!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t203").await;
    let dev_b_no_env = srv.enroll_pq_device(&bob, "dev_b_t203_no_env").await;
    let ws = "ws_t203_noop";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t203_v1",
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek,
                EnvelopeScope::Workspace,
                1,
                b"t203:a:v1",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let rev = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": dev_a.device_id,
            "recipient_device_id": dev_b_no_env.device_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::OK);
    let rev_body: Value = rev.json().await.unwrap();
    assert_eq!(rev_body["revoked_envelopes"], json!(0));

    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("active"));
    assert!(get_m.get("wkek_stale_reason").is_none_or(Value::is_null));
}

#[tokio::test]
async fn t2_non_manifest_resource_envelope_revoke_does_not_stale_workspace_wkek() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t204@veil.test", "AdminT204!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t204@veil.test", "AliceT204!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t204@veil.test", "BobPassT204!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t204").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t204").await;
    let ws = "ws_t204_private";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    let dek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t204_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t204:m:a:v1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t204:m:b:v1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws}/resources/res_doc_private_t204/envelopes"
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_priv_t204",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_a.device_id,
                "envelopes": [
                    build_pq_envelope_json(
                        &alice.user_id,
                        &dev_a.device_id,
                        dev_a.kp.public_key(),
                        &dek,
                        EnvelopeScope::File,
                        1,
                        b"t204:doc:a:v1",
                    ),
                    build_pq_envelope_json(
                        &bob.user_id,
                        &dev_b.device_id,
                        dev_b.kp.public_key(),
                        &dek,
                        EnvelopeScope::File,
                        1,
                        b"t204:doc:b:v1",
                    ),
                ],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    let rev_doc: Value = srv
        .client
        .post(srv.url(&format!(
            "/v1/workspaces/{ws}/resources/res_doc_private_t204/revoke"
        )))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({ "device_id": dev_a.device_id, "recipient_user_id": bob.user_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_doc["revoked_envelopes"], json!(1));

    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("active"));
}

#[tokio::test]
async fn t2_sequential_revocations_preserve_earliest_stale_reason_and_timestamp() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t205@veil.test", "AdminT205!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t205@veil.test", "AliceT205!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t205@veil.test", "BobPassT205!26", false)
        .await;
    let carol = srv
        .provision_actor("carol_t205@veil.test", "CarolT205!26", false)
        .await;
    let dave = srv
        .provision_actor("dave_t205@veil.test", "DavePassT205!26", false)
        .await;
    let eve = srv
        .provision_actor("eve_t205@veil.test", "EvePassT205!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t205").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t205").await;
    let dev_c = srv.enroll_pq_device(&carol, "dev_c_t205").await;
    let dev_d = srv.enroll_pq_device(&dave, "dev_d_t205").await;
    let dev_e = srv.enroll_pq_device(&eve, "dev_e_t205").await;

    let ws = "ws_t205_coalesce";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    for u in [&bob, &carol, &dave, &eve] {
        srv.assign_role(&admin, ws, &u.user_id, "editor").await;
    }

    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t205_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t205:a"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t205:b"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t205:c"
                ),
                build_pq_envelope_json(
                    &dave.user_id,
                    &dev_d.device_id,
                    dev_d.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t205:d"
                ),
                build_pq_envelope_json(
                    &eve.user_id,
                    &dev_e.device_id,
                    dev_e.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t205:e"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // T1: Device revoke (DEVICE_REVOKED)
    let t1 = srv.clock.now();
    assert_eq!(
        srv.revoke_device(&bob, &dev_b.device_id).await.status(),
        StatusCode::OK
    );

    // T2 (+60s): Role revoke (MEMBER_ROLE_REVOKED)
    srv.clock.advance_secs(60);
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/policies/{ws}/roles/revoke")))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "user_id": carol.user_id, "workspace_only": true }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // T3 (+60s): Manifest envelope revoke (ENVELOPE_REVOKED)
    srv.clock.advance_secs(60);
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "device_id": dev_a.device_id, "recipient_user_id": dave.user_id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // T4 (+60s): Account revoke (ACCOUNT_REVOKED)
    srv.clock.advance_secs(60);
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/admin/accounts/{}/revoke", eve.user_id)))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        get_m["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    let recorded_since = DateTime::parse_from_rfc3339(get_m["wkek_stale_since"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        recorded_since, t1,
        "COALESCE must preserve earliest stale_since timestamp T1"
    );
}

#[tokio::test]
async fn t2_enforce_stale_wkek_false_allows_writes_while_recording_stale_telemetry() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        enforce_stale_wkek_on_revocation: Some(false),
        ..ServerOpts::default()
    })
    .await;
    let admin = srv
        .provision_actor("admin_t206@veil.test", "AdminT206!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t206@veil.test", "AliceT206!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t206@veil.test", "BobPassT206!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_a1_t206").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t206").await;
    let ws = "ws_t206_optout";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t206_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t206:a1"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t206:b"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let rev_body: Value = srv
        .revoke_device(&bob, &dev_b.device_id)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(rev_body["affected_stale_workspace_ids"], json!([ws]));

    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        get_m["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    assert!(get_m["wkek_stale_since"].as_str().is_some());

    // Opt-out allows team-pool create, team-pool rotate, and manifest share despite stale status.
    let dek1 = random_key_32();
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_t206",
            &dev_a1.device_id,
            "blob_doc_t206_v1",
            build_team_pool_dek_json(ws, "res_doc_t206", &dek1, &wkek, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let dek2 = random_key_32();
    assert_eq!(
        srv.rotate_team_pool_doc(
            &alice,
            ws,
            "res_doc_t206",
            &dev_a1.device_id,
            "blob_doc_t206_v2",
            2,
            1,
            build_team_pool_dek_json(ws, "res_doc_t206", &dek2, &wkek, 1, 2),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let dev_a2 = srv.enroll_pq_device(&alice, "dev_a2_t206").await;
    assert_eq!(
        srv.share_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a2.device_id,
                dev_a2.kp.public_key(),
                &wkek,
                EnvelopeScope::Workspace,
                1,
                b"t206:a2",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
}

#[test]
fn t2_config_rejects_invalid_enforce_stale_wkek_env_values() {
    // Blank/whitespace falls back to fail-closed default `true` (same as unset).
    let empty_cfg = ServerConfig::from_lookup(|key| match key {
        "VEIL_TOTP_ENCRYPTION_KEY" => Some("44".repeat(32)),
        "VEIL_CAPABILITY_SIGNING_KEY" => Some("77".repeat(32)),
        "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION" => Some("   ".to_owned()),
        _ => None,
    })
    .unwrap();
    assert!(empty_cfg.enforce_stale_wkek_on_revocation);

    for bad in ["maybe", "2", "TRUE_ISH", "enabled", "on", "off"] {
        let res = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some("44".repeat(32)),
            "VEIL_CAPABILITY_SIGNING_KEY" => Some("77".repeat(32)),
            "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION" => Some(bad.to_owned()),
            _ => None,
        });
        assert!(
            matches!(res, Err(CoreError::InvalidConfig(_))),
            "expected InvalidConfig for `{bad}`, got {res:?}"
        );
    }
}

#[tokio::test]
async fn t2_manifest_rotate_rejects_duplicate_recipient_device_id_before_coverage_check() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t208@veil.test", "AdminT208!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t208@veil.test", "AliceT208!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t208@veil.test", "BobPassT208!26", false)
        .await;
    let carol = srv
        .provision_actor("carol_t208@veil.test", "CarolT208!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t208").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t208").await;
    let dev_c = srv.enroll_pq_device(&carol, "dev_c_t208").await;
    let ws = "ws_t208_dup";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &carol.user_id, "viewer").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t208_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t208:a:1"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t208:b:1"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t208:c:1"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&carol, &dev_c.device_id).await.status(),
        StatusCode::OK
    );

    let wkek_v2 = random_key_32();
    // Case 1: 2 envelopes BOTH targeting dev_a (omitting dev_b) — cannot inflate coverage count.
    let dup_inflate = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t208_v2_bad1",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t208:a:2a",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t208:a:2b",
                ),
            ],
        )
        .await;
    assert!(
        matches!(
            dup_inflate.status(),
            StatusCode::BAD_REQUEST | StatusCode::CONFLICT
        ),
        "duplicate device ID inflating coverage must fail closed, got {}",
        dup_inflate.status()
    );

    // Case 2: 3 envelopes (dev_a, dev_a, dev_b) — still rejected.
    let dup_extra = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t208_v2_bad2",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t208:a:2c",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t208:a:2d",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t208:b:2",
                ),
            ],
        )
        .await;
    assert!(
        matches!(
            dup_extra.status(),
            StatusCode::BAD_REQUEST | StatusCode::CONFLICT
        ),
        "duplicate device ID with full set must still fail closed, got {}",
        dup_extra.status()
    );

    // Manifest stayed at v1 and stale.
    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["current_key_version"], json!(1));
    assert_eq!(get_m["wkek_epoch_status"], json!("stale"));
}

#[tokio::test]
async fn t2_manifest_rotate_rejects_non_member_resource_guest_and_revoked_account() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t209@veil.test", "AdminT209!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t209@veil.test", "AliceT209!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t209@veil.test", "BobPassT209!26", false)
        .await;
    let eve = srv
        .provision_actor("eve_t209@veil.test", "EvePassT209!26", false)
        .await;
    let guest = srv
        .provision_actor("guest_t209@veil.test", "GuestT209!26", false)
        .await;
    let dave = srv
        .provision_actor("dave_t209@veil.test", "DavePassT209!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t209").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t209").await;
    let dev_e = srv.enroll_pq_device(&eve, "dev_e_t209").await;
    let dev_g = srv.enroll_pq_device(&guest, "dev_g_t209").await;
    let dev_d = srv.enroll_pq_device(&dave, "dev_d_t209").await;

    let ws = "ws_t209_non_member";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &dave.user_id, "viewer").await;
    srv.assign_resource_role(&admin, ws, "res_doc_t209", &guest.user_id, "viewer")
        .await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t209_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t209:a"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t209:b"
                ),
                build_pq_envelope_json(
                    &dave.user_id,
                    &dev_d.device_id,
                    dev_d.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t209:d"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Suspend Dave so his account is inactive (still has workspace role, but inactive account).
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/admin/accounts/{}/suspend", dave.user_id)))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let wkek_v2 = random_key_32();
    // Notice we omit Bob as well to verify RECIPIENT_NOT_IN_WORKSPACE takes precedence over ROTATION_ROSTER_INCOMPLETE.
    for (label, target_uid, target_dev) in [
        ("outsider_eve", &eve.user_id, &dev_e),
        ("resource_only_guest", &guest.user_id, &dev_g),
        ("suspended_dave", &dave.user_id, &dev_d),
    ] {
        let resp = srv
            .rotate_manifest(
                &alice,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a.device_id,
                "blob_t209_v2",
                2,
                1,
                None,
                vec![
                    build_pq_envelope_json(
                        &alice.user_id,
                        &dev_a.device_id,
                        dev_a.kp.public_key(),
                        &wkek_v2,
                        EnvelopeScope::Workspace,
                        2,
                        b"t209:a:2",
                    ),
                    build_pq_envelope_json(
                        target_uid,
                        &target_dev.device_id,
                        target_dev.kp.public_key(),
                        &wkek_v2,
                        EnvelopeScope::Workspace,
                        2,
                        b"t209:bad:2",
                    ),
                ],
            )
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::CONFLICT,
            "{label} should return 409"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(
            extract_error_code(&body),
            "RECIPIENT_NOT_IN_WORKSPACE",
            "{label} returned {body}"
        );
    }
}

#[tokio::test]
async fn t2_manifest_rotate_rejects_missing_member_or_missing_second_device() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t210@veil.test", "AdminT210!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t210@veil.test", "AliceT210!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t210@veil.test", "BobPassT210!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_a1_t210").await;
    let dev_a2 = srv.enroll_pq_device(&alice, "dev_a2_t210").await;
    let dev_b1 = srv.enroll_pq_device(&bob, "dev_b1_t210").await;
    let ws = "ws_t210_incomplete";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t210_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t210:a1"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t210:b1"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    // Mark stale via manifest envelope revoke on bob
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "device_id": dev_a1.device_id, "recipient_user_id": bob.user_id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let wkek_v2 = random_key_32();
    // (a) Missing Bob
    let miss_bob = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t210_v2a",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t210:a1:2",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t210:a2:2",
                ),
            ],
        )
        .await;
    assert_eq!(miss_bob.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&miss_bob.json::<Value>().await.unwrap()),
        "ROTATION_ROSTER_INCOMPLETE"
    );

    // (b) Missing Alice's second device
    let miss_a2 = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t210_v2b",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t210:a1:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t210:b1:2",
                ),
            ],
        )
        .await;
    assert_eq!(miss_a2.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&miss_a2.json::<Value>().await.unwrap()),
        "ROTATION_ROSTER_INCOMPLETE"
    );

    // Manifest remained v1 & stale.
    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["current_key_version"], json!(1));
    assert_eq!(get_m["wkek_epoch_status"], json!("stale"));
}

#[tokio::test]
async fn t2_manifest_rotate_rejects_classical_device_under_request_require_pq_true() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_pq_hybrid_kem: false,
        ..ServerOpts::default()
    })
    .await;
    let admin = srv
        .provision_actor("admin_t211@veil.test", "AdminT211!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t211@veil.test", "AliceT211!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t211@veil.test", "BobPassT211!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_pq_t211").await;
    let dev_b_classic = srv
        .enroll_classical_device(&bob, "dev_bob_classic_t211")
        .await;
    let ws = "ws_t211_req_pq";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t211_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t211:a"
                ),
                build_classical_envelope_json(
                    &bob.user_id,
                    &dev_b_classic.device_id,
                    dev_b_classic.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t211:b"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let wkek_v2 = random_key_32();
    // Attempt 1: omitting dev_bob_classic with require_pq: true -> 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION
    let resp1 = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t211_v2",
            2,
            1,
            Some(true),
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"t211:a:2",
            )],
        )
        .await;
    assert_eq!(resp1.status(), StatusCode::CONFLICT);
    let body1: Value = resp1.json().await.unwrap();
    assert_eq!(
        extract_error_code(&body1),
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );
    let msg1 = extract_error_message(&body1);
    assert!(msg1.contains(&bob.user_id), "msg missing user_id: {msg1}");
    assert!(
        msg1.contains(&dev_b_classic.device_id),
        "msg missing device_id: {msg1}"
    );

    // Attempt 2: including a classical envelope for dev_bob_classic with require_pq: true -> also rejected!
    let resp2 = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t211_v2b",
            2,
            1,
            Some(true),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t211:a:2",
                ),
                build_classical_envelope_json(
                    &bob.user_id,
                    &dev_b_classic.device_id,
                    dev_b_classic.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t211:b:2",
                ),
            ],
        )
        .await;
    assert_eq!(
        resp2.status(),
        StatusCode::CONFLICT,
        "expected 409 Conflict when classical envelope supplied under require_pq=true, got {}",
        resp2.status()
    );
    let body2: Value = resp2.json().await.unwrap();
    assert_eq!(
        extract_error_code(&body2),
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );
}

#[tokio::test]
async fn t2_manifest_rotate_rejects_classical_device_under_server_require_pq_flag() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_pq_hybrid_kem: true,
        ..ServerOpts::default()
    })
    .await;
    let admin = srv
        .provision_actor("admin_t212@veil.test", "AdminT212!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t212@veil.test", "AliceT212!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t212@veil.test", "BobPassT212!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_pq_t212").await;
    // Seed pre-existing classical device for Bob (simulating legacy device enrolled prior to enabling flag).
    let bob_classic_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let bob_dev_id = "dev_bob_legacy_t212";
    srv.key_vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: DeviceId::new(bob_dev_id).unwrap(),
            user_id: UserId::new(&bob.user_id).unwrap(),
            public_key_x25519: *bob_classic_kp.public_key().as_bytes(),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: Some("legacy-bob".to_owned()),
            status: DeviceKeyStatus::Active,
            enrolled_at: srv.clock.now(),
            revoked_at: None,
        })
        .await
        .unwrap();

    let ws = "ws_t212_srv_pq";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t212_v1",
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v1,
                EnvelopeScope::Workspace,
                1,
                b"t212:a:1",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let wkek_v2 = random_key_32();
    let resp = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t212_v2",
            2,
            1,
            None, // omitted: server VEIL_REQUIRE_PQ_HYBRID_KEM=true enforces strict PQ
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"t212:a:2",
            )],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        extract_error_code(&body),
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );
    let msg = extract_error_message(&body);
    assert!(
        msg.contains(&bob.user_id) && msg.contains(bob_dev_id),
        "msg={msg}"
    );
}

#[tokio::test]
async fn t2_manifest_rotate_cas_mismatch_and_non_plus_one_step_precedence() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t213@veil.test", "AdminT213!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t213@veil.test", "AliceT213!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t213@veil.test", "BobPassT213!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t213").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t213").await;
    let ws = "ws_t213_cas";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t213_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t213:a"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t213:b"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Intentionally submit INCOMPLETE envelopes (only Alice, omitting Bob) to prove CAS/+1 checks run BEFORE roster completeness.
    let wkek_new = random_key_32();

    // (a) CAS mismatch: expected_current_key_version = 99
    let cas_resp = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t213_cas",
            2,
            99,
            None,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_new,
                EnvelopeScope::Workspace,
                2,
                b"t213:a:2",
            )],
        )
        .await;
    assert_eq!(cas_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&cas_resp.json::<Value>().await.unwrap()),
        "STALE_WORKSPACE_KEY_VERSION"
    );

    // (b) Non-+1 step: new_key_version = 3 (skipping v2)
    let skip_resp = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t213_skip",
            3,
            1,
            None,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_new,
                EnvelopeScope::Workspace,
                3,
                b"t213:a:3",
            )],
        )
        .await;
    assert_eq!(skip_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&skip_resp.json::<Value>().await.unwrap()),
        "INVALID_WK_VERSION_STEP"
    );

    // (c) Rollback: new_key_version = 1
    let rb_resp = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t213_rb",
            1,
            1,
            None,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_new,
                EnvelopeScope::Workspace,
                1,
                b"t213:a:1",
            )],
        )
        .await;
    assert_eq!(rb_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&rb_resp.json::<Value>().await.unwrap()),
        "KEY_VERSION_ROLLBACK"
    );
}

#[tokio::test]
async fn t2_non_member_resource_guest_read_does_not_leak_workspace_wkek_epoch_status() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t214@veil.test", "AdminT214!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t214@veil.test", "AliceT214!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t214@veil.test", "BobPassT214!26", false)
        .await;
    let guest = srv
        .provision_actor("guest_t214@veil.test", "GuestT214!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t214").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t214").await;
    let dev_g = srv.enroll_pq_device(&guest, "dev_g_t214").await;

    let ws = "ws_t214_guest_leak";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_resource_role(&admin, ws, "res_guest_doc_t214", &guest.user_id, "viewer")
        .await;

    let wkek = random_key_32();
    let dek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t214_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t214:m:a"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek,
                    EnvelopeScope::Workspace,
                    1,
                    b"t214:m:b"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws}/resources/res_guest_doc_t214/envelopes"
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({
                "current_blob_id": "blob_guest_doc_t214",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_a.device_id,
                "envelopes": [
                    build_pq_envelope_json(&alice.user_id, &dev_a.device_id, dev_a.kp.public_key(), &dek, EnvelopeScope::File, 1, b"t214:d:a"),
                    build_pq_envelope_json(&guest.user_id, &dev_g.device_id, dev_g.kp.public_key(), &dek, EnvelopeScope::File, 1, b"t214:d:g"),
                ],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.revoke_device(&bob, &dev_b.device_id).await.status(),
        StatusCode::OK
    );

    // Guest GET and ephemeral retrieve must OMIT wkek_epoch_status, wkek_stale_reason, wkek_stale_since.
    let guest_get: Value = srv
        .get_envelopes(&guest, ws, "res_guest_doc_t214", &dev_g.device_id, None)
        .await
        .json()
        .await
        .unwrap();
    assert!(guest_get.get("wkek_epoch_status").is_none());
    assert!(guest_get.get("wkek_stale_reason").is_none());
    assert!(guest_get.get("wkek_stale_since").is_none());

    let guest_ret: Value = srv
        .retrieve_envelopes_ephemeral(&guest, ws, "res_guest_doc_t214", &dev_g.device_id, None)
        .await
        .json()
        .await
        .unwrap();
    assert!(guest_ret.get("wkek_epoch_status").is_none());
    assert!(guest_ret.get("wkek_stale_reason").is_none());
    assert!(guest_ret.get("wkek_stale_since").is_none());

    // Workspace member Alice reading the exact same restricted doc DOES see stale telemetry.
    let alice_get: Value = srv
        .get_envelopes(&alice, ws, "res_guest_doc_t214", &dev_a.device_id, None)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(alice_get["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        alice_get["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
}

#[tokio::test]
async fn t2_hndl_tainted_classical_wkek_returns_400_pq_required_before_409_stale() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_pq_hybrid_kem: true,
        enforce_stale_wkek_on_revocation: Some(true),
        ..ServerOpts::default()
    })
    .await;
    let admin = srv
        .provision_actor("admin_t215@veil.test", "AdminT215!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t215@veil.test", "AliceT215!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t215@veil.test", "BobPassT215!26", false)
        .await;
    let carol = srv
        .provision_actor("carol_t215@veil.test", "CarolT215!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t215").await;
    let dev_c = srv.enroll_pq_device(&carol, "dev_c_t215").await;

    // Seed Bob's pre-existing classical device + manifest v1 with Alice (hybrid), Carol (hybrid), Bob (classical).
    let bob_classic_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let bob_dev_id = "dev_bob_classic_t215";
    let now = srv.clock.now();
    srv.key_vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: DeviceId::new(bob_dev_id).unwrap(),
            user_id: UserId::new(&bob.user_id).unwrap(),
            public_key_x25519: *bob_classic_kp.public_key().as_bytes(),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: Some("legacy".to_owned()),
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    let ws = "ws_t215_hndl_order";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &carol.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    let dek_v1 = random_key_32();
    let ws_id = WorkspaceId::new(ws).unwrap();
    let manifest_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

    // Seed manifest v1 containing both hybrid and classical envelopes + an existing team-pool doc at v1.
    let alice_wrap = wrap_key_hybrid_with_options(
        &wkek_v1,
        dev_a.kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 1,
            aad: b"t215:a:1",
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (a_ct, a_tag) = alice_wrap
        .wrapped_key_ciphertext
        .split_at(alice_wrap.wrapped_key_ciphertext.len() - 16);
    let bob_wrap = wrap_key_with_options(
        &wkek_v1,
        bob_classic_kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 1,
            aad: b"t215:b:1",
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (b_ct, b_tag) = bob_wrap
        .wrapped_key_ciphertext
        .split_at(bob_wrap.wrapped_key_ciphertext.len() - 16);

    srv.key_vault
        .create_resource_with_envelopes(
            OpaqueResourceRecord {
                workspace_id: ws_id.clone(),
                resource_id: manifest_id.clone(),
                current_blob_id: BlobId::new("blob_t215_m_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: UserId::new(&alice.user_id).unwrap(),
                created_at: now,
                updated_at: now,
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
            },
            vec![
                WrappedKeyEnvelopeRecord {
                    envelope_id: Uuid::new_v4(),
                    workspace_id: ws_id.clone(),
                    resource_id: manifest_id.clone(),
                    recipient_user_id: UserId::new(&alice.user_id).unwrap(),
                    recipient_device_id: DeviceId::new(&dev_a.device_id).unwrap(),
                    key_version: 1,
                    wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
                    payload_cipher_suite: CipherSuite::Aes256Gcm,
                    ephemeral_public_key: alice_wrap.ephemeral_public_key.try_into().unwrap(),
                    kem_ciphertext: alice_wrap.kem_ciphertext,
                    nonce: alice_wrap.nonce.try_into().unwrap(),
                    wrapped_key_ciphertext: a_ct.to_vec(),
                    integrity_tag: a_tag.try_into().unwrap(),
                    aad_context: b"t215:a:1".to_vec(),
                    status: WrappedEnvelopeStatus::Active,
                    created_at: now,
                    revoked_at: None,
                },
                WrappedKeyEnvelopeRecord {
                    envelope_id: Uuid::new_v4(),
                    workspace_id: ws_id.clone(),
                    resource_id: manifest_id,
                    recipient_user_id: UserId::new(&bob.user_id).unwrap(),
                    recipient_device_id: DeviceId::new(bob_dev_id).unwrap(),
                    key_version: 1,
                    wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
                    payload_cipher_suite: CipherSuite::Aes256Gcm,
                    ephemeral_public_key: bob_wrap.ephemeral_public_key.try_into().unwrap(),
                    kem_ciphertext: None,
                    nonce: bob_wrap.nonce.try_into().unwrap(),
                    wrapped_key_ciphertext: b_ct.to_vec(),
                    integrity_tag: b_tag.try_into().unwrap(),
                    aad_context: b"t215:b:1".to_vec(),
                    status: WrappedEnvelopeStatus::Active,
                    created_at: now,
                    revoked_at: None,
                },
            ],
        )
        .await
        .unwrap();

    // Seed existing team-pool doc before strict-PQ was enforced so we can also test rotate precedence.
    let wrapped_dek = WorkspaceFileKeyEnvelope::wrap(
        &dek_v1,
        &wkek_v1,
        ws,
        "res_doc_t215_existing",
        CipherSuite::Aes256Gcm,
        CipherSuite::Aes256Gcm,
        1,
        1,
    )
    .unwrap();
    let (dct, dtag) = wrapped_dek.split_ciphertext_and_tag().unwrap();
    srv.key_vault
        .create_resource_with_workspace_wrapped_dek(
            OpaqueResourceRecord {
                workspace_id: ws_id.clone(),
                resource_id: ResourceId::new("res_doc_t215_existing").unwrap(),
                current_blob_id: BlobId::new("blob_doc_t215_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: UserId::new(&alice.user_id).unwrap(),
                created_at: now,
                updated_at: now,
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
            },
            WorkspaceWrappedDekRecord {
                wrapped_dek_id: Uuid::new_v4(),
                workspace_id: ws_id,
                resource_id: ResourceId::new("res_doc_t215_existing").unwrap(),
                key_version: 1,
                wk_version: 1,
                wrap_algorithm: CipherSuite::Aes256Gcm,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                nonce: wrapped_dek.nonce.clone().try_into().unwrap(),
                wrapped_dek_ciphertext: dct.to_vec(),
                integrity_tag: *dtag,
                aad_context: wrapped_dek.canonical_aad(),
                status: WrappedEnvelopeStatus::Active,
                created_at: now,
                revoked_at: None,
            },
            false,
            false,
        )
        .await
        .unwrap();

    // Revoke Bob's classical device -> v1 is now BOTH HNDL-tainted AND stale.
    assert_eq!(
        srv.revoke_device(&bob, bob_dev_id).await.status(),
        StatusCode::OK
    );

    // Team-pool create and rotate at wk_version=1 MUST return 400 PQ_HYBRID_KEM_REQUIRED before 409 WKEK_EPOCH_STALE!
    let create_hndl = srv
        .create_team_pool_doc(
            &alice,
            ws,
            "res_doc_t215_new",
            &dev_a.device_id,
            "blob_doc_t215_new",
            build_team_pool_dek_json(ws, "res_doc_t215_new", &random_key_32(), &wkek_v1, 1, 1),
        )
        .await;
    assert_eq!(create_hndl.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        extract_error_code(&create_hndl.json::<Value>().await.unwrap()),
        "PQ_HYBRID_KEM_REQUIRED"
    );

    let rot_hndl = srv
        .rotate_team_pool_doc(
            &alice,
            ws,
            "res_doc_t215_existing",
            &dev_a.device_id,
            "blob_doc_t215_v2",
            2,
            1,
            build_team_pool_dek_json(
                ws,
                "res_doc_t215_existing",
                &random_key_32(),
                &wkek_v1,
                1,
                2,
            ),
        )
        .await;
    assert_eq!(rot_hndl.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        extract_error_code(&rot_hndl.json::<Value>().await.unwrap()),
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // Rotate to clean PQ v2 (Alice + Carol), then revoke Carol's PQ device -> now v2 is PQ-clean but stale -> 409 WKEK_EPOCH_STALE.
    let wkek_v2 = random_key_32();
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t215_m_v2",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t215:a:2"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t215:c:2"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        srv.revoke_device(&carol, &dev_c.device_id).await.status(),
        StatusCode::OK
    );

    let create_stale = srv
        .create_team_pool_doc(
            &alice,
            ws,
            "res_doc_t215_after_pq",
            &dev_a.device_id,
            "blob_doc_t215_after",
            build_team_pool_dek_json(
                ws,
                "res_doc_t215_after_pq",
                &random_key_32(),
                &wkek_v2,
                2,
                1,
            ),
        )
        .await;
    assert_eq!(create_stale.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&create_stale.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );
}

#[tokio::test]
async fn t2_resource_scoped_role_revocation_does_not_stale_workspace_wkek() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t216@veil.test", "AdminT216!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t216@veil.test", "AliceT216!26", false)
        .await;
    let guest1 = srv
        .provision_actor("guest1_t216@veil.test", "Guest1T216!26", false)
        .await;
    let guest2 = srv
        .provision_actor("guest2_t216@veil.test", "Guest2T216!26", false)
        .await;
    let guest3 = srv
        .provision_actor("guest3_t216@veil.test", "Guest3T216!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t216").await;
    let ws = "ws_t216_res_role";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_resource_role(&admin, ws, "res_doc_1", &guest1.user_id, "viewer")
        .await;
    srv.assign_resource_role(&admin, ws, "res_doc_2", &guest2.user_id, "viewer")
        .await;
    srv.assign_resource_role(&admin, ws, "res_doc_3", &guest3.user_id, "viewer")
        .await;

    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t216_m_v1",
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek,
                EnvelopeScope::Workspace,
                1,
                b"t216:a",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // 1. POST /roles/revoke with explicit resource_id
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/policies/{ws}/roles/revoke")))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "user_id": guest1.user_id, "resource_id": "res_doc_1" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 2. DELETE /roles/{guest2}?resource_id=res_doc_2
    assert_eq!(
        srv.client
            .delete(srv.url(&format!(
                "/v1/policies/{ws}/roles/{}?resource_id=res_doc_2",
                guest2.user_id
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 3. Revoke guest3 who ONLY holds a resource-scoped role WITHOUT passing resource_id
    assert_eq!(
        srv.client
            .delete(srv.url(&format!("/v1/policies/{ws}/roles/{}", guest3.user_id)))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("active"));
    assert!(get_m.get("wkek_stale_reason").is_none_or(Value::is_null));
}

#[tokio::test]
async fn t2_last_owner_revocation_rejection_leaves_workspace_active() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t217@veil.test", "AdminT217!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t217@veil.test", "AliceT217!26", false)
        .await;
    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t217").await;
    let ws = "ws_t217_last_owner";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    let wkek = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t217_m_v1",
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek,
                EnvelopeScope::Workspace,
                1,
                b"t217:a",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let rev_resp = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws}/roles/revoke")))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({ "user_id": alice.user_id, "workspace_only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::CONFLICT);
    let err: Value = rev_resp.json().await.unwrap();
    assert_eq!(extract_error_code(&err), "LAST_WORKSPACE_OWNER");

    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("active"));
}

#[tokio::test]
async fn t2_legacy_workspace_manifest_resource_id_full_stale_gating_and_recovery_parity() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t218@veil.test", "AdminT218!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t218@veil.test", "AliceT218!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t218@veil.test", "BobPassT218!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_a1_t218").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t218").await;
    let ws = "ws_t218_legacy";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    let dek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t218_legacy_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t218:a1"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t218:b"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_t218",
            &dev_a1.device_id,
            "blob_doc_t218_v1",
            build_team_pool_dek_json(ws, "res_doc_t218", &dek_v1, &wkek_v1, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let rev: Value = srv
        .revoke_device(&bob, &dev_b.device_id)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(rev["affected_stale_workspace_ids"], json!([ws]));

    // All 3 gated writes return 409 WKEK_EPOCH_STALE.
    assert_eq!(
        extract_error_code(
            &srv.create_team_pool_doc(
                &alice,
                ws,
                "res_doc_t218_new",
                &dev_a1.device_id,
                "blob_t218_new",
                build_team_pool_dek_json(ws, "res_doc_t218_new", &random_key_32(), &wkek_v1, 1, 1),
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        ),
        "WKEK_EPOCH_STALE"
    );
    assert_eq!(
        extract_error_code(
            &srv.rotate_team_pool_doc(
                &alice,
                ws,
                "res_doc_t218",
                &dev_a1.device_id,
                "blob_doc_t218_v2",
                2,
                1,
                build_team_pool_dek_json(ws, "res_doc_t218", &random_key_32(), &wkek_v1, 1, 2),
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        ),
        "WKEK_EPOCH_STALE"
    );
    let dev_a2 = srv.enroll_pq_device(&alice, "dev_a2_t218").await;
    assert_eq!(
        extract_error_code(
            &srv.share_envelopes(
                &alice,
                ws,
                LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a1.device_id,
                vec![build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t218:a2"
                )],
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        ),
        "WKEK_EPOCH_STALE"
    );

    // Reads preserved with stale telemetry.
    let get_m: Value = srv
        .get_envelopes(
            &alice,
            ws,
            LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("stale"));

    // Rotate legacy manifest v1 -> v2 (covering both Alice active devices) -> active & unblocked.
    let wkek_v2 = random_key_32();
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws,
            LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t218_legacy_v2",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t218:a1:2"
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t218:a2:2"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_t218_new",
            &dev_a1.device_id,
            "blob_t218_new",
            build_team_pool_dek_json(ws, "res_doc_t218_new", &random_key_32(), &wkek_v2, 2, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn t2_multi_workspace_device_revoke_isolates_unaffected_workspaces_and_sorts_ids() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t219@veil.test", "AdminT219!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t219@veil.test", "AliceT219!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t219@veil.test", "BobPassT219!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t219").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t219").await;

    let ws_z = "ws_t219_z";
    let ws_a = "ws_t219_a";
    let ws_m = "ws_t219_m";

    for ws in [ws_z, ws_a] {
        srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
        srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
        let wkek = random_key_32();
        assert_eq!(
            srv.create_manifest(
                &alice,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a.device_id,
                &format!("blob_{ws}_v1"),
                vec![
                    build_pq_envelope_json(
                        &alice.user_id,
                        &dev_a.device_id,
                        dev_a.kp.public_key(),
                        &wkek,
                        EnvelopeScope::Workspace,
                        1,
                        format!("{ws}:a").as_bytes()
                    ),
                    build_pq_envelope_json(
                        &bob.user_id,
                        &dev_b.device_id,
                        dev_b.kp.public_key(),
                        &wkek,
                        EnvelopeScope::Workspace,
                        1,
                        format!("{ws}:b").as_bytes()
                    ),
                ],
            )
            .await
            .status(),
            StatusCode::CREATED
        );
    }

    // ws_m has ONLY Alice (Bob is NOT a member).
    srv.assign_role(&admin, ws_m, &alice.user_id, "owner").await;
    let wkek_m = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws_m,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_ws_m_v1",
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_m,
                EnvelopeScope::Workspace,
                1,
                b"ws_m:a",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    let rev_body: Value = srv
        .revoke_device(&bob, &dev_b.device_id)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        rev_body["affected_stale_workspace_ids"],
        json!([ws_a, ws_z]),
        "affected_stale_workspace_ids must be lexicographically sorted and omit unaffected ws_m"
    );

    for ws in [ws_a, ws_z] {
        let m: Value = srv
            .get_envelopes(
                &alice,
                ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a.device_id,
                None,
            )
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(m["wkek_epoch_status"], json!("stale"));
    }

    let m_unaff: Value = srv
        .get_envelopes(
            &alice,
            ws_m,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(m_unaff["wkek_epoch_status"], json!("active"));

    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws_m,
            "res_doc_m_ok",
            &dev_a.device_id,
            "blob_doc_m_ok",
            build_team_pool_dek_json(ws_m, "res_doc_m_ok", &random_key_32(), &wkek_m, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_pg_duplicate_device_and_strict_pq_and_roster_checks_parity() {
    let pool = connect_live_pg_pool(16).await;
    let srv = StaleWkekTestServer::spawn_postgres(pool, ServerOpts::default()).await;

    let admin = srv
        .provision_isolated_admin(
            &format!("{}@veil.test", unique_id("adm_t220")),
            "AdminT220!26",
        )
        .await;
    let alice = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("alice_t220")),
            "AliceT220!26",
            false,
        )
        .await;
    let bob = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("bob_t220")),
            "BobPassT220!26",
            false,
        )
        .await;
    let carol = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("carol_t220")),
            "CarolT220!26",
            false,
        )
        .await;
    let outsider = srv
        .provision_actor(
            &format!("{}@veil.test", unique_id("out_t220")),
            "OutPassT220!26",
            false,
        )
        .await;

    let dev_a = srv.enroll_pq_device(&alice, &unique_id("dev_a_t220")).await;
    let dev_b_classic = srv
        .enroll_classical_device(&bob, &unique_id("dev_b_t220"))
        .await;
    let dev_c = srv.enroll_pq_device(&carol, &unique_id("dev_c_t220")).await;
    let dev_o = srv
        .enroll_pq_device(&outsider, &unique_id("dev_o_t220"))
        .await;

    let ws = unique_id("ws_pg_t220");
    srv.assign_role(&admin, &ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, &ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, &ws, &carol.user_id, "viewer").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_t220_v1"),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t220:a:1"
                ),
                build_classical_envelope_json(
                    &bob.user_id,
                    &dev_b_classic.device_id,
                    dev_b_classic.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t220:b:1"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t220:c:1"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Trigger COALESCE earliest reason preservation on PG: first ENVELOPE_REVOKED at T1, then DEVICE_REVOKED at T2.
    let t1 = srv.clock.now();
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "device_id": dev_a.device_id, "recipient_user_id": carol.user_id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    srv.clock.advance_secs(45);
    assert_eq!(
        srv.revoke_device(&carol, &dev_c.device_id).await.status(),
        StatusCode::OK
    );
    let m_stale: Value = srv
        .get_envelopes(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        m_stale["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_ENVELOPE_REVOKED)
    );
    let recorded_t1 = DateTime::parse_from_rfc3339(m_stale["wkek_stale_since"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(recorded_t1, t1);

    let wkek_v2 = random_key_32();
    // 1. Duplicate recipient_device_id rejected.
    let dup = srv
        .rotate_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_dup"),
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:a:2a",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:a:2b",
                ),
            ],
        )
        .await;
    assert!(matches!(
        dup.status(),
        StatusCode::BAD_REQUEST | StatusCode::CONFLICT
    ));

    // 2. Non-member -> RECIPIENT_NOT_IN_WORKSPACE
    let non_mem = srv
        .rotate_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_nm"),
            2,
            1,
            None,
            vec![build_pq_envelope_json(
                &outsider.user_id,
                &dev_o.device_id,
                dev_o.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"t220:o:2",
            )],
        )
        .await;
    assert_eq!(non_mem.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&non_mem.json::<Value>().await.unwrap()),
        "RECIPIENT_NOT_IN_WORKSPACE"
    );

    // 3. Classical device under require_pq=true -> CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION
    let strict_pq = srv
        .rotate_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_pq"),
            2,
            1,
            Some(true),
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"t220:a:2",
            )],
        )
        .await;
    assert_eq!(strict_pq.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&strict_pq.json::<Value>().await.unwrap()),
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );

    // 4. Incomplete roster (omitting Bob) -> ROTATION_ROSTER_INCOMPLETE
    let incomplete = srv
        .rotate_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_inc"),
            2,
            1,
            None,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"t220:a:2",
            )],
        )
        .await;
    assert_eq!(incomplete.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&incomplete.json::<Value>().await.unwrap()),
        "ROTATION_ROSTER_INCOMPLETE"
    );

    // 5. Device-ownership spoofing (active member Alice paired with outsider's device) -> 409 DEVICE_OWNERSHIP_MISMATCH
    let spoof = srv
        .rotate_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_spoof"),
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_o.device_id,
                    dev_o.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:spoof:2",
                ),
                build_classical_envelope_json(
                    &bob.user_id,
                    &dev_b_classic.device_id,
                    dev_b_classic.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:b:2",
                ),
            ],
        )
        .await;
    assert_eq!(spoof.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&spoof.json::<Value>().await.unwrap()),
        "DEVICE_OWNERSHIP_MISMATCH"
    );

    // 6. Revoked-device smuggling (revoked dev_c of active member Carol) -> 409 DEVICE_KEY_REVOKED
    let smuggle_revoked = srv
        .rotate_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_rev_smuggle"),
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:a:2",
                ),
                build_classical_envelope_json(
                    &bob.user_id,
                    &dev_b_classic.device_id,
                    dev_b_classic.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:b:2",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:c_rev:2",
                ),
            ],
        )
        .await;
    assert_eq!(smuggle_revoked.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&smuggle_revoked.json::<Value>().await.unwrap()),
        "DEVICE_KEY_REVOKED"
    );

    // 7. Nonexistent recipient device -> 404 Not Found
    let ghost_dev_id = unique_id("dev_ghost_pg");
    let unknown_dev = srv
        .rotate_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_ghost"),
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:a:2",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &ghost_dev_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:ghost:2",
                ),
                build_classical_envelope_json(
                    &bob.user_id,
                    &dev_b_classic.device_id,
                    dev_b_classic.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:b:2",
                ),
            ],
        )
        .await;
    assert_eq!(unknown_dev.status(), StatusCode::NOT_FOUND);

    // 8. Pure-PQ active roster + require_pq=true + classical wrap -> 400 PQ_HYBRID_KEM_REQUIRED
    //    (NOT 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION).
    //    Upgrade Bob to PQ-only by revoking dev_b_classic and enrolling dev_b_pq.
    assert_eq!(
        srv.revoke_device(&bob, &dev_b_classic.device_id)
            .await
            .status(),
        StatusCode::OK
    );
    let dev_b_pq = srv
        .enroll_pq_device(&bob, &unique_id("dev_b_pq_t220"))
        .await;
    let classical_downgrade = srv
        .rotate_manifest(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            &unique_id("blob_pq_downgrade"),
            2,
            1,
            Some(true),
            vec![
                build_classical_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    &dev_a.kp.public_key().x25519,
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:a_cls:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_pq.device_id,
                    dev_b_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t220:bpq:2",
                ),
            ],
        )
        .await;
    assert_eq!(classical_downgrade.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        extract_error_code(&classical_downgrade.json::<Value>().await.unwrap()),
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // Verify zero partial commits: manifest still at v1 & stale.
    let still_v1: Value = srv
        .get_envelopes(
            &alice,
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(still_v1["current_key_version"], json!(1));
    assert_eq!(still_v1["wkek_epoch_status"], json!("stale"));
}

// ===========================================================================
// TIER 3 — Cross-Feature Combinations & Concurrency Stress (9 Tests)
// ===========================================================================

// ---- Pairwise Cross-Feature HTTP Flows (5 Tests — InMemory, Every CI OS) ----

#[tokio::test]
async fn t3_pairwise_role_revoke_blocks_team_pool_read_preserved_rotate_recovers() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t301@veil.test", "AdminT301!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t301@veil.test", "AliceT301!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t301@veil.test", "BobPassT301!26", false)
        .await;
    let carol = srv
        .provision_actor("carol_t301@veil.test", "CarolT301!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t301").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t301").await;
    let dev_c = srv.enroll_pq_device(&carol, "dev_c_t301").await;
    let ws = "ws_t301_role_flow";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &carol.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    let dek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t301_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t301:a:1"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t301:b:1"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t301:c:1"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_t301_1",
            &dev_a.device_id,
            "blob_doc_t301_1",
            build_team_pool_dek_json(ws, "res_doc_t301_1", &dek_v1, &wkek_v1, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // 1. Revoke Bob's workspace role -> MEMBER_ROLE_REVOKED
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/policies/{ws}/roles/revoke")))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "user_id": bob.user_id, "workspace_only": true }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 2. Team-pool create fails 409 WKEK_EPOCH_STALE
    let blk = srv
        .create_team_pool_doc(
            &carol,
            ws,
            "res_doc_t301_blocked",
            &dev_c.device_id,
            "blob_blk",
            build_team_pool_dek_json(ws, "res_doc_t301_blocked", &random_key_32(), &wkek_v1, 1, 1),
        )
        .await;
    assert_eq!(blk.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&blk.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    // 3. GET & POST /retrieve on manifest and existing doc succeed with stale telemetry
    let get_m: Value = srv
        .get_envelopes(
            &carol,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_c.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(get_m["wkek_epoch_status"], json!("stale"));
    assert_eq!(
        get_m["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_MEMBER_ROLE_REVOKED)
    );
    let ret_d: Value = srv
        .retrieve_envelopes_ephemeral(&carol, ws, "res_doc_t301_1", &dev_c.device_id, None)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(ret_d["wkek_epoch_status"], json!("stale"));

    // 4. Rotate manifest v1 -> v2 excluding Bob, covering 100% remaining active devices (Alice + Carol)
    let wkek_v2 = random_key_32();
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t301_m_v2",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t301:a:2"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c.device_id,
                    dev_c.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t301:c:2"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );

    // 5. Team-pool create at wk_version=2 succeeds (201 Created)
    assert_eq!(
        srv.create_team_pool_doc(
            &carol,
            ws,
            "res_doc_t301_v2",
            &dev_c.device_id,
            "blob_doc_t301_v2",
            build_team_pool_dek_json(ws, "res_doc_t301_v2", &random_key_32(), &wkek_v2, 2, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn t3_pairwise_device_revoke_blocks_share_strict_pq_blocked_then_revoke_classical_recovers() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t302@veil.test", "AdminT302!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t302@veil.test", "AliceT302!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t302@veil.test", "BobPassT302!26", false)
        .await;
    let carol = srv
        .provision_actor("carol_t302@veil.test", "CarolT302!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_a1_t302").await;
    let dev_b_pq = srv.enroll_pq_device(&bob, "dev_b_pq_t302").await;
    let dev_b_old = srv.enroll_pq_device(&bob, "dev_b_old_t302").await;
    let dev_c_classic = srv
        .enroll_classical_device(&carol, "dev_c_classic_t302")
        .await;
    let dev_c_pq = srv.enroll_pq_device(&carol, "dev_c_pq_t302").await;

    let ws = "ws_t302_pq_share";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &carol.user_id, "viewer").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t302_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t302:a1"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_pq.device_id,
                    dev_b_pq.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t302:bpq"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_old.device_id,
                    dev_b_old.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t302:bold"
                ),
                build_classical_envelope_json(
                    &carol.user_id,
                    &dev_c_classic.device_id,
                    dev_c_classic.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t302:ccl"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c_pq.device_id,
                    dev_c_pq.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t302:cpq"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // 1. Revoke Bob's old device -> stale (DEVICE_REVOKED) at T1
    let t1 = srv.clock.now();
    assert_eq!(
        srv.revoke_device(&bob, &dev_b_old.device_id).await.status(),
        StatusCode::OK
    );

    // 2. Manifest /share returns 409 WKEK_EPOCH_STALE
    let dev_a2 = srv.enroll_pq_device(&alice, "dev_a2_t302").await;
    let share_blk = srv
        .share_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a2.device_id,
                dev_a2.kp.public_key(),
                &wkek_v1,
                EnvelopeScope::Workspace,
                1,
                b"t302:a2",
            )],
        )
        .await;
    assert_eq!(share_blk.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&share_blk.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    // 3. Strict-PQ rotate blocked by Carol's classical device
    let wkek_v2 = random_key_32();
    let pq_blk = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t302_v2",
            2,
            1,
            Some(true),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t302:a1:2",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t302:a2:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_pq.device_id,
                    dev_b_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t302:bpq:2",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c_pq.device_id,
                    dev_c_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t302:cpq:2",
                ),
            ],
        )
        .await;
    assert_eq!(pq_blk.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&pq_blk.json::<Value>().await.unwrap()),
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );

    // 4. Advance clock & revoke Carol's classical device -> earliest stale timestamp T1 preserved
    srv.clock.advance_secs(50);
    assert_eq!(
        srv.revoke_device(&carol, &dev_c_classic.device_id)
            .await
            .status(),
        StatusCode::OK
    );
    let m_stale: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        DateTime::parse_from_rfc3339(m_stale["wkek_stale_since"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc),
        t1
    );

    // 5. Retry strict-PQ rotation -> 200 OK (active, all_active_envelopes_pq_hybrid == true)
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t302_v2",
            2,
            1,
            Some(true),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t302:a1:2"
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t302:a2:2"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_pq.device_id,
                    dev_b_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t302:bpq:2"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c_pq.device_id,
                    dev_c_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t302:cpq:2"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );
    let m_active: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(m_active["wkek_epoch_status"], json!("active"));
    assert_eq!(m_active["all_active_envelopes_pq_hybrid"], json!(true));

    // 6. Manifest /share for newly enrolled PQ device now succeeds (201)
    let dev_a3 = srv.enroll_pq_device(&alice, "dev_a3_t302").await;
    assert_eq!(
        srv.share_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a3.device_id,
                dev_a3.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"t302:a3:2"
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn t3_pairwise_manifest_envelope_revoke_blocks_team_rotate_incomplete_rejected_then_recovers()
{
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t303@veil.test", "AdminT303!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t303@veil.test", "AliceT303!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t303@veil.test", "BobPassT303!26", false)
        .await;

    let dev_a = srv.enroll_pq_device(&alice, "dev_a_t303").await;
    let dev_b = srv.enroll_pq_device(&bob, "dev_b_t303").await;
    let ws = "ws_t303_env_rev";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    let dek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t303_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t303:a:1"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t303:b:1"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws,
            "res_doc_t303",
            &dev_a.device_id,
            "blob_doc_t303_v1",
            build_team_pool_dek_json(ws, "res_doc_t303", &dek_v1, &wkek_v1, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // 1. Manifest /revoke -> ENVELOPE_REVOKED
    assert_eq!(
        srv.client
            .post(srv.url(&format!(
                "/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
            )))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&json!({ "device_id": dev_a.device_id, "recipient_user_id": bob.user_id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 2. Team-pool doc rotate returns 409 WKEK_EPOCH_STALE
    let doc_rot_blk = srv
        .rotate_team_pool_doc(
            &alice,
            ws,
            "res_doc_t303",
            &dev_a.device_id,
            "blob_doc_t303_v2",
            2,
            1,
            build_team_pool_dek_json(ws, "res_doc_t303", &random_key_32(), &wkek_v1, 1, 2),
        )
        .await;
    assert_eq!(doc_rot_blk.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&doc_rot_blk.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    // 3. Manifest rotate omitting Bob's still-active device -> 409 ROTATION_ROSTER_INCOMPLETE
    let wkek_v2 = random_key_32();
    let inc = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t303_m_v2",
            2,
            1,
            None,
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a.device_id,
                dev_a.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"t303:a:2",
            )],
        )
        .await;
    assert_eq!(inc.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&inc.json::<Value>().await.unwrap()),
        "ROTATION_ROSTER_INCOMPLETE"
    );

    // 4. Complete manifest rotate covering Alice + Bob -> stale -> active
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a.device_id,
            "blob_t303_m_v2",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a.device_id,
                    dev_a.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t303:a:2"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b.device_id,
                    dev_b.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t303:b:2"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );

    // 5. Team-pool doc rotate at wk_version=2 now succeeds (200 OK)
    assert_eq!(
        srv.rotate_team_pool_doc(
            &alice,
            ws,
            "res_doc_t303",
            &dev_a.device_id,
            "blob_doc_t303_v2",
            2,
            1,
            build_team_pool_dek_json(ws, "res_doc_t303", &random_key_32(), &wkek_v2, 2, 2),
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn t3_pairwise_strict_dpop_v3_device_revoke_kills_session_stales_wkek_and_audits() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_device_pop: true,
        ..ServerOpts::default()
    })
    .await;
    let admin = srv
        .provision_actor("admin_t304@veil.test", "AdminT304!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t304@veil.test", "AliceT304!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t304@veil.test", "BobPassT304!26", false)
        .await;

    let dev_adm = srv.enroll_dpop_pq_device(&admin, "dev_adm_t304").await;
    let dev_a = srv.enroll_dpop_pq_device(&alice, "dev_a_t304").await;
    let dev_b = srv.enroll_dpop_pq_device(&bob, "dev_b_t304").await;

    let ws = "ws_t304_dpop";
    // Assign roles via DPoP-signed admin requests.
    for (uid, role) in [(&alice.user_id, "owner"), (&bob.user_id, "editor")] {
        let resp = srv
            .send_dpop_request(
                Method::POST,
                &format!("/v1/policies/{ws}/roles"),
                None,
                &admin,
                true,
                &dev_adm.device_id,
                dev_adm.dpop_sk.as_ref().unwrap(),
                Some(&json!({ "user_id": uid, "role": role })),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Create manifest via DPoP.
    let wkek_v1 = random_key_32();
    let create_m = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
            None,
            &alice,
            true,
            &dev_a.device_id,
            dev_a.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "current_blob_id": "blob_t304_m_v1",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_a.device_id,
                "envelopes": [
                    build_pq_envelope_json(&alice.user_id, &dev_a.device_id, dev_a.kp.public_key(), &wkek_v1, EnvelopeScope::Workspace, 1, b"t304:a:1"),
                    build_pq_envelope_json(&bob.user_id, &dev_b.device_id, dev_b.kp.public_key(), &wkek_v1, EnvelopeScope::Workspace, 1, b"t304:b:1"),
                ],
            })),
        )
        .await;
    assert_eq!(create_m.status(), StatusCode::CREATED);

    // Bob revokes his own DPoP-bound device via DPoP-signed request.
    let rev_b = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/devices/{}/revoke", dev_b.device_id),
            None,
            &bob,
            true,
            &dev_b.device_id,
            dev_b.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await;
    assert_eq!(rev_b.status(), StatusCode::OK);
    let rev_b_body: Value = rev_b.json().await.unwrap();
    assert_eq!(rev_b_body["affected_stale_workspace_ids"], json!([ws]));

    // Bob's bound session is immediately rejected (401/403) on subsequent DPoP requests.
    let bob_after = srv
        .send_dpop_request(
            Method::GET,
            &format!("/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}"),
            Some(&format!("workspace_id={ws}&device_id={}", dev_b.device_id)),
            &bob,
            true,
            &dev_b.device_id,
            dev_b.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await;
    assert!(
        matches!(
            bob_after.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ),
        "revoked device session must fail closed, got {}",
        bob_after.status()
    );

    // Alice's team-pool create via DPoP fails 409 WKEK_EPOCH_STALE.
    let doc_blk = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws}/resources/res_doc_t304/envelopes"),
            None,
            &alice,
            true,
            &dev_a.device_id,
            dev_a.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "current_blob_id": "blob_doc_t304",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_a.device_id,
                "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_doc_t304", &random_key_32(), &wkek_v1, 1, 1),
            })),
        )
        .await;
    assert_eq!(doc_blk.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&doc_blk.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    // Alice rotates WKEK via DPoP -> active.
    let wkek_v2 = random_key_32();
    let rot_ok = srv
        .send_dpop_request(
            Method::POST,
            "/v1/keys/rotate",
            None,
            &alice,
            true,
            &dev_a.device_id,
            dev_a.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": "blob_t304_m_v2",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": dev_a.device_id,
                "envelopes": [build_pq_envelope_json(&alice.user_id, &dev_a.device_id, dev_a.kp.public_key(), &wkek_v2, EnvelopeScope::Workspace, 2, b"t304:a:2")],
            })),
        )
        .await;
    assert_eq!(rot_ok.status(), StatusCode::OK);

    // Verify full audit chain via admin DPoP request + offline verify_audit_chain + zero secret leakage.
    let audit_resp = srv
        .send_dpop_request(
            Method::GET,
            "/v1/admin/audit-log",
            None,
            &admin,
            true,
            &dev_adm.device_id,
            dev_adm.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await;
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_body: Value = audit_resp.json().await.unwrap();
    let entries: Vec<AuditLogEntry> =
        serde_json::from_value(audit_body["entries"].clone()).unwrap();
    verify_audit_chain(&entries).unwrap();
    let audit_text = serde_json::to_string(&entries).unwrap();
    assert!(!audit_text.contains(&alice.access_token));
    assert!(!audit_text.contains(&bob.password));
}

#[tokio::test]
async fn t3_pairwise_config_flag_matrix_enforce_stale_x_server_pq_x_request_pq() {
    for enforce_stale in [true, false] {
        for server_pq in [true, false] {
            for req_pq in [true, false] {
                let srv = StaleWkekTestServer::spawn(ServerOpts {
                    require_device_pop: false,
                    require_pq_hybrid_kem: server_pq,
                    enforce_stale_wkek_on_revocation: Some(enforce_stale),
                })
                .await;
                let admin = srv
                    .provision_actor("adm_mtx@veil.test", "AdmMtxPass!26", true)
                    .await;
                let alice = srv
                    .provision_actor("alice_mtx@veil.test", "AliceMtxPass!26", false)
                    .await;
                let bob = srv
                    .provision_actor("bob_mtx@veil.test", "BobMtxPass!26", false)
                    .await;
                let carol = srv
                    .provision_actor("carol_mtx@veil.test", "CarolMtxPass!26", false)
                    .await;

                let dev_a = srv.enroll_pq_device(&alice, "dev_a_mtx").await;
                let dev_b = srv.enroll_pq_device(&bob, "dev_b_mtx").await;

                // Seed Carol's pre-existing active classical device so we can test strict-PQ rotation under both server_pq settings.
                let carol_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
                let carol_dev_id = "dev_c_classic_mtx";
                srv.key_vault
                    .register_device_key(DevicePublicKeyRecord {
                        device_id: DeviceId::new(carol_dev_id).unwrap(),
                        user_id: UserId::new(&carol.user_id).unwrap(),
                        public_key_x25519: *carol_kp.public_key().as_bytes(),
                        public_key_mlkem768: None,
                        public_key_ed25519: None,
                        algorithm: DevicePublicKeyAlgorithm::X25519,
                        trust_posture: DeviceTrustPosture::Trusted,
                        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                        label: None,
                        status: DeviceKeyStatus::Active,
                        enrolled_at: srv.clock.now(),
                        revoked_at: None,
                    })
                    .await
                    .unwrap();

                let ws = "ws_mtx";
                srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
                srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
                srv.assign_role(&admin, ws, &carol.user_id, "viewer").await;

                // Create PQ-only v1 manifest (Alice + Bob) so v1 is NOT HNDL-tainted, then revoke Bob to make v1 stale.
                let wkek_v1 = random_key_32();
                assert_eq!(
                    srv.create_manifest(
                        &alice,
                        ws,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &dev_a.device_id,
                        "blob_mtx_v1",
                        vec![
                            build_pq_envelope_json(
                                &alice.user_id,
                                &dev_a.device_id,
                                dev_a.kp.public_key(),
                                &wkek_v1,
                                EnvelopeScope::Workspace,
                                1,
                                b"mtx:a:1"
                            ),
                            build_pq_envelope_json(
                                &bob.user_id,
                                &dev_b.device_id,
                                dev_b.kp.public_key(),
                                &wkek_v1,
                                EnvelopeScope::Workspace,
                                1,
                                b"mtx:b:1"
                            ),
                        ],
                    )
                    .await
                    .status(),
                    StatusCode::CREATED
                );
                assert_eq!(
                    srv.revoke_device(&bob, &dev_b.device_id).await.status(),
                    StatusCode::OK
                );

                // 1. Stale team-pool create: 409 WKEK_EPOCH_STALE iff enforce_stale, else 201 Created.
                let doc_resp = srv
                    .create_team_pool_doc(
                        &alice,
                        ws,
                        "res_doc_mtx",
                        &dev_a.device_id,
                        "blob_doc_mtx",
                        build_team_pool_dek_json(
                            ws,
                            "res_doc_mtx",
                            &random_key_32(),
                            &wkek_v1,
                            1,
                            1,
                        ),
                    )
                    .await;
                if enforce_stale {
                    assert_eq!(
                        doc_resp.status(),
                        StatusCode::CONFLICT,
                        "cell ({enforce_stale},{server_pq},{req_pq})"
                    );
                    assert_eq!(
                        extract_error_code(&doc_resp.json::<Value>().await.unwrap()),
                        "WKEK_EPOCH_STALE"
                    );
                } else {
                    assert_eq!(
                        doc_resp.status(),
                        StatusCode::CREATED,
                        "cell ({enforce_stale},{server_pq},{req_pq})"
                    );
                }

                // 2. Manifest rotation while Carol holds an active classical device:
                //    409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION iff (server_pq || req_pq), else 200 OK.
                let wkek_v2 = random_key_32();
                let envs = if server_pq || req_pq {
                    vec![build_pq_envelope_json(
                        &alice.user_id,
                        &dev_a.device_id,
                        dev_a.kp.public_key(),
                        &wkek_v2,
                        EnvelopeScope::Workspace,
                        2,
                        b"mtx:a:2",
                    )]
                } else {
                    vec![
                        build_pq_envelope_json(
                            &alice.user_id,
                            &dev_a.device_id,
                            dev_a.kp.public_key(),
                            &wkek_v2,
                            EnvelopeScope::Workspace,
                            2,
                            b"mtx:a:2",
                        ),
                        build_classical_envelope_json(
                            &carol.user_id,
                            carol_dev_id,
                            carol_kp.public_key(),
                            &wkek_v2,
                            EnvelopeScope::Workspace,
                            2,
                            b"mtx:c:2",
                        ),
                    ]
                };
                let rot_resp = srv
                    .rotate_manifest(
                        &alice,
                        ws,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &dev_a.device_id,
                        "blob_mtx_v2",
                        2,
                        1,
                        Some(req_pq),
                        envs,
                    )
                    .await;
                if server_pq || req_pq {
                    assert_eq!(
                        rot_resp.status(),
                        StatusCode::CONFLICT,
                        "cell ({enforce_stale},{server_pq},{req_pq})"
                    );
                    assert_eq!(
                        extract_error_code(&rot_resp.json::<Value>().await.unwrap()),
                        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
                    );
                } else {
                    assert_eq!(
                        rot_resp.status(),
                        StatusCode::OK,
                        "cell ({enforce_stale},{server_pq},{req_pq})"
                    );
                }
            }
        }
    }
}

// ---- Direct Store Builders for High-Contention Concurrency Races (T3-06..T3-09) ----

fn make_store_account(user_id: &str, now: DateTime<Utc>) -> AccountRecord {
    AccountRecord {
        user_id: UserId::new(user_id).unwrap(),
        username: format!("{user_id}@veil.test"),
        password_hash: "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g".to_owned(),
        role: AccountRole::User,
        status: AccountStatus::Active,
        credentials_version: 1,
        created_at: now,
        updated_at: now,
        status_changed_at: None,
    }
}

fn make_store_session(user_id: &str, device_id: Option<&str>, now: DateTime<Utc>) -> SessionRecord {
    let mut ah = [0u8; 32];
    let mut rh = [0u8; 32];
    OsRng.fill_bytes(&mut ah);
    OsRng.fill_bytes(&mut rh);
    SessionRecord {
        session_id: Uuid::new_v4(),
        user_id: UserId::new(user_id).unwrap(),
        device_id: device_id.map(|d| DeviceId::new(d).unwrap()),
        access_token_hash: ah,
        refresh_token_hash: rh,
        access_expires_at: now + TimeDelta::hours(1),
        refresh_expires_at: now + TimeDelta::hours(2),
        revoked_at: None,
        created_at: now,
        last_refreshed_at: None,
    }
}

fn make_store_pq_device(
    user_id: &str,
    device_id: &str,
    now: DateTime<Utc>,
) -> (DevicePublicKeyRecord, HybridClientKeyPair) {
    let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let rec = DevicePublicKeyRecord {
        device_id: DeviceId::new(device_id).unwrap(),
        user_id: UserId::new(user_id).unwrap(),
        public_key_x25519: *kp.public_key().x25519.as_bytes(),
        public_key_mlkem768: Some(kp.public_key().ml_kem_768.as_bytes().to_vec()),
        public_key_ed25519: None,
        algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
        trust_posture: DeviceTrustPosture::Trusted,
        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
        label: Some("race-dev".to_owned()),
        status: DeviceKeyStatus::Active,
        enrolled_at: now,
        revoked_at: None,
    };
    (rec, kp)
}

fn make_store_resource(
    ws: &str,
    res: &str,
    blob: &str,
    created_by: &str,
    now: DateTime<Utc>,
) -> OpaqueResourceRecord {
    OpaqueResourceRecord {
        workspace_id: WorkspaceId::new(ws).unwrap(),
        resource_id: ResourceId::new(res).unwrap(),
        current_blob_id: BlobId::new(blob).unwrap(),
        current_key_version: 1,
        classification_tags: vec![],
        created_by: UserId::new(created_by).unwrap(),
        created_at: now,
        updated_at: now,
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
    }
}

#[allow(clippy::too_many_arguments)]
fn make_store_pq_envelope(
    ws: &str,
    res: &str,
    uid: &str,
    dev_id: &str,
    pk: &HybridPublicKey,
    key: &SecretBuffer,
    key_version: u32,
    now: DateTime<Utc>,
) -> WrappedKeyEnvelopeRecord {
    let aad = format!("{ws}:{res}:{dev_id}:v{key_version}").into_bytes();
    let wrapped = wrap_key_hybrid_with_options(
        key,
        pk,
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version,
            aad: &aad,
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (ct, tag) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: WorkspaceId::new(ws).unwrap(),
        resource_id: ResourceId::new(res).unwrap(),
        recipient_user_id: UserId::new(uid).unwrap(),
        recipient_device_id: DeviceId::new(dev_id).unwrap(),
        key_version,
        wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: wrapped.ephemeral_public_key.try_into().unwrap(),
        kem_ciphertext: wrapped.kem_ciphertext,
        nonce: wrapped.nonce.try_into().unwrap(),
        wrapped_key_ciphertext: ct.to_vec(),
        integrity_tag: tag.try_into().unwrap(),
        aad_context: aad,
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    }
}

fn make_store_team_dek(
    ws: &str,
    res: &str,
    dek: &SecretBuffer,
    wkek: &SecretBuffer,
    wk_version: u32,
    key_version: u32,
    now: DateTime<Utc>,
) -> WorkspaceWrappedDekRecord {
    let wrapped = WorkspaceFileKeyEnvelope::wrap(
        dek,
        wkek,
        ws,
        res,
        CipherSuite::Aes256Gcm,
        CipherSuite::Aes256Gcm,
        wk_version,
        key_version,
    )
    .unwrap();
    let (ct, tag) = wrapped.split_ciphertext_and_tag().unwrap();
    WorkspaceWrappedDekRecord {
        wrapped_dek_id: Uuid::new_v4(),
        workspace_id: WorkspaceId::new(ws).unwrap(),
        resource_id: ResourceId::new(res).unwrap(),
        key_version,
        wk_version,
        wrap_algorithm: CipherSuite::Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        nonce: wrapped.nonce.clone().try_into().unwrap(),
        wrapped_dek_ciphertext: ct.to_vec(),
        integrity_tag: *tag,
        aad_context: wrapped.canonical_aad(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    }
}

fn make_store_role(
    ws: &str,
    uid: &str,
    role: WorkspaceRole,
    granted_by: &str,
    now: DateTime<Utc>,
) -> WorkspaceRoleAssignment {
    WorkspaceRoleAssignment {
        workspace_id: WorkspaceId::new(ws).unwrap(),
        resource_id: None,
        user_id: UserId::new(uid).unwrap(),
        role,
        granted_by: UserId::new(granted_by).unwrap(),
        granted_at: now,
        revoked_at: None,
    }
}

// ---- High-Contention Concurrency & Deadlock-Freedom Races (4 Tests) ----

#[tokio::test]
async fn t3_in_memory_concurrent_revocations_rotations_shares_and_password_rotate_zero_deadlocks() {
    let run = async {
        for round in 0..12u32 {
            let (id_raw, pol_raw, kv_raw) = InMemoryIdentityStore::new_linked_triple(64);
            let identity = Arc::new(id_raw);
            let policy = Arc::new(pol_raw);
            let kv = Arc::new(kv_raw);
            let now = Utc::now();

            let owner = format!("usr_own_r{round}");
            let bob = format!("usr_bob_r{round}");
            let carol = format!("usr_car_r{round}");
            let ws_a = format!("ws_mem_a_r{round}");
            let ws_b = format!("ws_mem_b_r{round}");
            let doc_res = format!("res_doc_r{round}");

            for u in [&owner, &bob, &carol] {
                identity
                    .create_account(make_store_account(u, now))
                    .await
                    .unwrap();
            }

            let (dev_own_rec, dev_own_kp) =
                make_store_pq_device(&owner, &format!("dev_own_r{round}"), now);
            let (dev_bob_rec, dev_bob_kp) =
                make_store_pq_device(&bob, &format!("dev_bob_r{round}"), now);
            let (dev_car_rec, dev_car_kp) =
                make_store_pq_device(&carol, &format!("dev_car_r{round}"), now);
            let (dev_new_rec, dev_new_kp) =
                make_store_pq_device(&bob, &format!("dev_bob_new_r{round}"), now);
            let (dev_share_rec, dev_share_kp) =
                make_store_pq_device(&owner, &format!("dev_own_sh_r{round}"), now);

            for rec in [&dev_own_rec, &dev_bob_rec, &dev_car_rec, &dev_share_rec] {
                kv.register_device_key(rec.clone()).await.unwrap();
            }

            let bob_sess = make_store_session(&bob, Some(dev_bob_rec.device_id.as_str()), now);
            let bob_sess_id = bob_sess.session_id;
            let bob_sess_access_hash = bob_sess.access_token_hash;
            identity
                .create_session(
                    bob_sess,
                    1,
                    SessionCreationLimits {
                        max_active_per_user: 16,
                        max_retained_per_user: 64,
                    },
                )
                .await
                .unwrap();

            for ws in [&ws_a, &ws_b] {
                policy
                    .upsert_role_assignment(make_store_role(
                        ws,
                        &owner,
                        WorkspaceRole::Owner,
                        &owner,
                        now,
                    ))
                    .await
                    .unwrap();
                policy
                    .upsert_role_assignment(make_store_role(
                        ws,
                        &bob,
                        WorkspaceRole::Editor,
                        &owner,
                        now,
                    ))
                    .await
                    .unwrap();
                policy
                    .upsert_role_assignment(make_store_role(
                        ws,
                        &carol,
                        WorkspaceRole::Viewer,
                        &owner,
                        now,
                    ))
                    .await
                    .unwrap();

                let wkek = random_key_32();
                kv.create_resource_with_envelopes(
                    make_store_resource(
                        ws,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &format!("blob_{ws}_v1"),
                        &owner,
                        now,
                    ),
                    vec![
                        make_store_pq_envelope(
                            ws,
                            WORKSPACE_MANIFEST_RESOURCE_ID,
                            &owner,
                            dev_own_rec.device_id.as_str(),
                            dev_own_kp.public_key(),
                            &wkek,
                            1,
                            now,
                        ),
                        make_store_pq_envelope(
                            ws,
                            WORKSPACE_MANIFEST_RESOURCE_ID,
                            &bob,
                            dev_bob_rec.device_id.as_str(),
                            dev_bob_kp.public_key(),
                            &wkek,
                            1,
                            now,
                        ),
                        make_store_pq_envelope(
                            ws,
                            WORKSPACE_MANIFEST_RESOURCE_ID,
                            &carol,
                            dev_car_rec.device_id.as_str(),
                            dev_car_kp.public_key(),
                            &wkek,
                            1,
                            now,
                        ),
                    ],
                )
                .await
                .unwrap();
            }

            let dek = random_key_32();
            kv.create_resource_with_envelopes(
                make_store_resource(
                    &ws_a,
                    &doc_res,
                    &format!("blob_doc_r{round}_v1"),
                    &owner,
                    now,
                ),
                vec![
                    make_store_pq_envelope(
                        &ws_a,
                        &doc_res,
                        &owner,
                        dev_own_rec.device_id.as_str(),
                        dev_own_kp.public_key(),
                        &dek,
                        1,
                        now,
                    ),
                    make_store_pq_envelope(
                        &ws_a,
                        &doc_res,
                        &bob,
                        dev_bob_rec.device_id.as_str(),
                        dev_bob_kp.public_key(),
                        &dek,
                        1,
                        now,
                    ),
                ],
            )
            .await
            .unwrap();

            let barrier = Arc::new(Barrier::new(10));
            let wkek_v2 = random_key_32();
            let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(10);

            // 1. revoke_device_key(bob)
            {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let dev_id = dev_bob_rec.device_id.clone();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = kv
                        .revoke_device_key(&dev_id, now + TimeDelta::seconds(1))
                        .await;
                }));
            }
            // 2. revoke_all_user_keys(carol)
            {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let uid = UserId::new(&carol).unwrap();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = kv
                        .revoke_all_user_keys(&uid, now + TimeDelta::seconds(2))
                        .await;
                }));
            }
            // 3. revoke_role_assignment_atomic(ws_b, bob)
            {
                let b = Arc::clone(&barrier);
                let pol = Arc::clone(&policy);
                let ws_id = WorkspaceId::new(&ws_b).unwrap();
                let own_uid = UserId::new(&owner).unwrap();
                let bob_uid = UserId::new(&bob).unwrap();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = pol
                        .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                            actor_user_id: own_uid,
                            actor_is_global_admin: true,
                            workspace_id: ws_id,
                            resource_id: None,
                            target_user_id: bob_uid,
                            workspace_only: true,
                            now: now + TimeDelta::seconds(3),
                        })
                        .await;
                }));
            }
            // 4. manifest revoke_resource_envelopes(ws_a, carol)
            {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let ws_id = WorkspaceId::new(&ws_a).unwrap();
                let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
                let car_uid = UserId::new(&carol).unwrap();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = kv
                        .revoke_resource_envelopes(
                            &ws_id,
                            &res_id,
                            Some(&car_uid),
                            None,
                            None,
                            now + TimeDelta::seconds(4),
                        )
                        .await;
                }));
            }
            // 5. manifest rotate_resource_keys(ws_a)
            {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let ws_id = WorkspaceId::new(&ws_a).unwrap();
                let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
                let envs = vec![
                    make_store_pq_envelope(
                        &ws_a,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &carol,
                        dev_car_rec.device_id.as_str(),
                        dev_car_kp.public_key(),
                        &wkek_v2,
                        2,
                        now,
                    ),
                    make_store_pq_envelope(
                        &ws_a,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &bob,
                        dev_bob_rec.device_id.as_str(),
                        dev_bob_kp.public_key(),
                        &wkek_v2,
                        2,
                        now,
                    ),
                    make_store_pq_envelope(
                        &ws_a,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &owner,
                        dev_own_rec.device_id.as_str(),
                        dev_own_kp.public_key(),
                        &wkek_v2,
                        2,
                        now,
                    ),
                    make_store_pq_envelope(
                        &ws_a,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &owner,
                        dev_share_rec.device_id.as_str(),
                        dev_share_kp.public_key(),
                        &wkek_v2,
                        2,
                        now,
                    ),
                ];
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = kv
                        .rotate_resource_keys(
                            &ws_id,
                            &res_id,
                            BlobId::new("blob_m_rot_v2").unwrap(),
                            2,
                            Some(1),
                            envs,
                            false,
                            now + TimeDelta::seconds(5),
                        )
                        .await;
                }));
            }
            // 6. non-manifest doc rotate_resource_keys(ws_a, doc_res)
            {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let ws_id = WorkspaceId::new(&ws_a).unwrap();
                let res_id = ResourceId::new(&doc_res).unwrap();
                let dek2 = random_key_32();
                let envs = vec![
                    make_store_pq_envelope(
                        &ws_a,
                        &doc_res,
                        &bob,
                        dev_bob_rec.device_id.as_str(),
                        dev_bob_kp.public_key(),
                        &dek2,
                        2,
                        now,
                    ),
                    make_store_pq_envelope(
                        &ws_a,
                        &doc_res,
                        &owner,
                        dev_own_rec.device_id.as_str(),
                        dev_own_kp.public_key(),
                        &dek2,
                        2,
                        now,
                    ),
                ];
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = kv
                        .rotate_resource_keys(
                            &ws_id,
                            &res_id,
                            BlobId::new("blob_doc_rot_v2").unwrap(),
                            2,
                            Some(1),
                            envs,
                            false,
                            now + TimeDelta::seconds(6),
                        )
                        .await;
                }));
            }
            // 7. store_wrapped_envelopes_batch(ws_b, manifest, dev_share)
            {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let ws_id = WorkspaceId::new(&ws_b).unwrap();
                let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
                let env = make_store_pq_envelope(
                    &ws_b,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_share_rec.device_id.as_str(),
                    dev_share_kp.public_key(),
                    &random_key_32(),
                    1,
                    now,
                );
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = kv
                        .store_wrapped_envelopes_batch(&ws_id, &res_id, vec![env], true)
                        .await;
                }));
            }
            // 8. create_resource_with_workspace_wrapped_dek(ws_a)
            {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let res_team = format!("res_team_r{round}");
                let rec = make_store_resource(
                    &ws_a,
                    &res_team,
                    &format!("blob_team_r{round}"),
                    &owner,
                    now,
                );
                let wdek = make_store_team_dek(
                    &ws_a,
                    &res_team,
                    &random_key_32(),
                    &random_key_32(),
                    1,
                    1,
                    now,
                );
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = kv
                        .create_resource_with_workspace_wrapped_dek(rec, wdek, false, true)
                        .await;
                }));
            }
            // 9. register_device_key(bob, dev_new)
            {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let _keep_kp = dev_new_kp;
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = kv.register_device_key(dev_new_rec).await;
                }));
            }
            // 10. rotate_password_hash(bob)
            {
                let b = Arc::clone(&barrier);
                let id = Arc::clone(&identity);
                let bob_uid = UserId::new(&bob).unwrap();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let _ = id
                        .rotate_password_hash(PasswordRotation {
                            user_id: bob_uid,
                            expected_credentials_version: 1,
                            new_password_hash: "$argon2id$v=19$m=1024,t=1,p=1$c2FsdDI$aGFzaDI"
                                .to_owned(),
                            keep_session_id: bob_sess_id,
                            step_up_assertion_id: None,
                            now: now + TimeDelta::seconds(7),
                        })
                        .await;
                }));
            }

            for h in handles {
                h.await.unwrap();
            }

            // Post-round invariant 1: Bob's session bound to revoked device MUST be revoked.
            let bob_sess_after = identity
                .find_session_by_access_hash(&bob_sess_access_hash)
                .await
                .unwrap()
                .unwrap();
            assert!(
                bob_sess_after.revoked_at.is_some(),
                "round {round}: session bound to revoked device must be revoked"
            );

            // Post-round invariant 2: if any revoked device holds a manifest envelope at current_key_version,
            // manifest wkek_epoch_status MUST be Stale.
            for ws in [&ws_a, &ws_b] {
                let ws_id = WorkspaceId::new(ws).unwrap();
                let m_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
                let manifest = kv
                    .find_opaque_resource(&ws_id, &m_id)
                    .await
                    .unwrap()
                    .unwrap();
                let all_envs = kv
                    .list_wrapped_envelopes(&ws_id, &m_id, None, false)
                    .await
                    .unwrap();
                let mut revoked_dev_in_current_epoch = false;
                for env in all_envs
                    .iter()
                    .filter(|e| e.key_version == manifest.current_key_version)
                {
                    if let Some(dev) = kv.find_device_key(&env.recipient_device_id).await.unwrap()
                        && dev.status == DeviceKeyStatus::Revoked
                    {
                        revoked_dev_in_current_epoch = true;
                        break;
                    }
                }
                if revoked_dev_in_current_epoch {
                    assert_eq!(
                        manifest.wkek_epoch_status,
                        WkekEpochStatus::Stale,
                        "round {round} ws={ws}: revoked device holds envelope at current_key_version={} yet manifest is active!",
                        manifest.current_key_version
                    );
                }
            }
        }
    };

    tokio::time::timeout(Duration::from_secs(15), run)
        .await
        .expect("InMemory concurrency stress deadlocked (exceeded 15s timeout)");
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_pg_concurrent_global_lock_hierarchy_all_transactions_zero_40p01_deadlocks() {
    let pool = connect_live_pg_pool(20).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));

    for round in 0..16u32 {
        let now = Utc::now();
        let owner = unique_id(&format!("usr_pg_own_r{round}"));
        let bob = unique_id(&format!("usr_pg_bob_r{round}"));
        let carol = unique_id(&format!("usr_pg_car_r{round}"));
        let ws_a = unique_id(&format!("ws_pg_a_r{round}"));
        let ws_b = unique_id(&format!("ws_pg_b_r{round}"));
        let doc_res = unique_id(&format!("res_pg_doc_r{round}"));
        let team_doc = unique_id(&format!("res_pg_team_r{round}"));

        for u in [&owner, &bob, &carol] {
            identity
                .create_account(make_store_account(u, now))
                .await
                .unwrap();
        }

        let (dev_own_rec, dev_own_kp) = make_store_pq_device(&owner, &unique_id("dev_own"), now);
        let (dev_bob_rec, dev_bob_kp) = make_store_pq_device(&bob, &unique_id("dev_bob"), now);
        let (dev_car_rec, dev_car_kp) = make_store_pq_device(&carol, &unique_id("dev_car"), now);
        let (dev_sh_rec, dev_sh_kp) = make_store_pq_device(&owner, &unique_id("dev_sh"), now);
        let (dev_new_rec, _dev_new_kp) = make_store_pq_device(&bob, &unique_id("dev_new"), now);
        for rec in [&dev_own_rec, &dev_bob_rec, &dev_car_rec, &dev_sh_rec] {
            kv.register_device_key(rec.clone()).await.unwrap();
        }

        // Bob has 2 sessions: one already bound to dev_bob, one unbound for bind_session_device race.
        let bob_bound_sess = make_store_session(&bob, Some(dev_bob_rec.device_id.as_str()), now);
        let bob_bound_id = bob_bound_sess.session_id;
        let bob_unbound_sess = make_store_session(&bob, None, now);
        let bob_unbound_id = bob_unbound_sess.session_id;
        for s in [bob_bound_sess, bob_unbound_sess] {
            identity
                .create_session(
                    s,
                    1,
                    SessionCreationLimits {
                        max_active_per_user: 16,
                        max_retained_per_user: 64,
                    },
                )
                .await
                .unwrap();
        }

        let wkek_v1 = random_key_32();
        for ws in [&ws_a, &ws_b] {
            policy
                .upsert_role_assignment(make_store_role(
                    ws,
                    &owner,
                    WorkspaceRole::Owner,
                    &owner,
                    now,
                ))
                .await
                .unwrap();
            policy
                .upsert_role_assignment(make_store_role(
                    ws,
                    &bob,
                    WorkspaceRole::Editor,
                    &owner,
                    now,
                ))
                .await
                .unwrap();
            policy
                .upsert_role_assignment(make_store_role(
                    ws,
                    &carol,
                    WorkspaceRole::Viewer,
                    &owner,
                    now,
                ))
                .await
                .unwrap();
            kv.create_resource_with_envelopes(
                make_store_resource(
                    ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &unique_id("blob_m"),
                    &owner,
                    now,
                ),
                vec![
                    make_store_pq_envelope(
                        ws,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &owner,
                        dev_own_rec.device_id.as_str(),
                        dev_own_kp.public_key(),
                        &wkek_v1,
                        1,
                        now,
                    ),
                    make_store_pq_envelope(
                        ws,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &bob,
                        dev_bob_rec.device_id.as_str(),
                        dev_bob_kp.public_key(),
                        &wkek_v1,
                        1,
                        now,
                    ),
                    make_store_pq_envelope(
                        ws,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &carol,
                        dev_car_rec.device_id.as_str(),
                        dev_car_kp.public_key(),
                        &wkek_v1,
                        1,
                        now,
                    ),
                ],
            )
            .await
            .unwrap();
        }

        let dek_v1 = random_key_32();
        kv.create_resource_with_envelopes(
            make_store_resource(&ws_a, &doc_res, &unique_id("blob_doc"), &owner, now),
            vec![
                make_store_pq_envelope(
                    &ws_a,
                    &doc_res,
                    &owner,
                    dev_own_rec.device_id.as_str(),
                    dev_own_kp.public_key(),
                    &dek_v1,
                    1,
                    now,
                ),
                make_store_pq_envelope(
                    &ws_a,
                    &doc_res,
                    &bob,
                    dev_bob_rec.device_id.as_str(),
                    dev_bob_kp.public_key(),
                    &dek_v1,
                    1,
                    now,
                ),
            ],
        )
        .await
        .unwrap();
        kv.create_resource_with_workspace_wrapped_dek(
            make_store_resource(&ws_a, &team_doc, &unique_id("blob_td"), &owner, now),
            make_store_team_dek(&ws_a, &team_doc, &dek_v1, &wkek_v1, 1, 1, now),
            false,
            true,
        )
        .await
        .unwrap();

        let ws_c = unique_id("ws_pg_c");
        for (uid, role) in [
            (&owner, WorkspaceRole::Owner),
            (&bob, WorkspaceRole::Editor),
        ] {
            policy
                .upsert_role_assignment(make_store_role(&ws_c, uid, role, &owner, now))
                .await
                .unwrap();
        }

        let barrier = Arc::new(Barrier::new(15));
        let wkek_v2 = random_key_32();
        let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(15);

        // 1. revoke_device_key(bob) across ws_a + ws_b
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let dev_id = dev_bob_rec.device_id.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .revoke_device_key(&dev_id, now + TimeDelta::seconds(1))
                    .await;
                assert_no_pg_deadlock(&res, "revoke_device_key");
            }));
        }
        // 2. revoke_all_user_keys(carol) across ws_a + ws_b
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let uid = UserId::new(&carol).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .revoke_all_user_keys(&uid, now + TimeDelta::seconds(2))
                    .await;
                assert_no_pg_deadlock(&res, "revoke_all_user_keys");
            }));
        }
        // 3. revoke_role_assignment_atomic(ws_b, bob)
        {
            let b = Arc::clone(&barrier);
            let pol = Arc::clone(&policy);
            let ws_id = WorkspaceId::new(&ws_b).unwrap();
            let own_uid = UserId::new(&owner).unwrap();
            let bob_uid = UserId::new(&bob).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = pol
                    .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                        actor_user_id: own_uid,
                        actor_is_global_admin: true,
                        workspace_id: ws_id,
                        resource_id: None,
                        target_user_id: bob_uid,
                        workspace_only: true,
                        now: now + TimeDelta::seconds(3),
                    })
                    .await;
                assert_no_pg_deadlock(&res, "revoke_role_assignment_atomic");
            }));
        }
        // 4. manifest revoke_resource_envelopes(ws_a, carol)
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = WorkspaceId::new(&ws_a).unwrap();
            let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
            let car_uid = UserId::new(&carol).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .revoke_resource_envelopes(
                        &ws_id,
                        &res_id,
                        Some(&car_uid),
                        None,
                        None,
                        now + TimeDelta::seconds(4),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "manifest revoke_resource_envelopes");
            }));
        }
        // 5. manifest rotate_resource_keys(ws_a) with intentionally REVERSED new_envelopes order
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = WorkspaceId::new(&ws_a).unwrap();
            let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
            let mut envs = vec![
                make_store_pq_envelope(
                    &ws_a,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own_rec.device_id.as_str(),
                    dev_own_kp.public_key(),
                    &wkek_v2,
                    2,
                    now,
                ),
                make_store_pq_envelope(
                    &ws_a,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &bob,
                    dev_bob_rec.device_id.as_str(),
                    dev_bob_kp.public_key(),
                    &wkek_v2,
                    2,
                    now,
                ),
                make_store_pq_envelope(
                    &ws_a,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &carol,
                    dev_car_rec.device_id.as_str(),
                    dev_car_kp.public_key(),
                    &wkek_v2,
                    2,
                    now,
                ),
                make_store_pq_envelope(
                    &ws_a,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_sh_rec.device_id.as_str(),
                    dev_sh_kp.public_key(),
                    &wkek_v2,
                    2,
                    now,
                ),
            ];
            envs.sort_by(|a, b| {
                b.recipient_device_id
                    .as_str()
                    .cmp(a.recipient_device_id.as_str())
            });
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .rotate_resource_keys(
                        &ws_id,
                        &res_id,
                        BlobId::new(unique_id("blob_m2")).unwrap(),
                        2,
                        Some(1),
                        envs,
                        false,
                        now + TimeDelta::seconds(5),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "manifest rotate_resource_keys");
            }));
        }
        // 6. non-manifest rotate_resource_keys(ws_a, doc_res) with intentionally REVERSED new_envelopes
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = WorkspaceId::new(&ws_a).unwrap();
            let res_id = ResourceId::new(&doc_res).unwrap();
            let dek2 = random_key_32();
            let mut envs = vec![
                make_store_pq_envelope(
                    &ws_a,
                    &doc_res,
                    &owner,
                    dev_own_rec.device_id.as_str(),
                    dev_own_kp.public_key(),
                    &dek2,
                    2,
                    now,
                ),
                make_store_pq_envelope(
                    &ws_a,
                    &doc_res,
                    &bob,
                    dev_bob_rec.device_id.as_str(),
                    dev_bob_kp.public_key(),
                    &dek2,
                    2,
                    now,
                ),
            ];
            envs.sort_by(|a, b| {
                b.recipient_device_id
                    .as_str()
                    .cmp(a.recipient_device_id.as_str())
            });
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .rotate_resource_keys(
                        &ws_id,
                        &res_id,
                        BlobId::new(unique_id("blob_d2")).unwrap(),
                        2,
                        Some(1),
                        envs,
                        false,
                        now + TimeDelta::seconds(6),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "doc rotate_resource_keys");
            }));
        }
        // 7. store_wrapped_envelopes_batch(ws_b, manifest, dev_sh)
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = WorkspaceId::new(&ws_b).unwrap();
            let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
            let env = make_store_pq_envelope(
                &ws_b,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &owner,
                dev_sh_rec.device_id.as_str(),
                dev_sh_kp.public_key(),
                &wkek_v1,
                1,
                now,
            );
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .store_wrapped_envelopes_batch(&ws_id, &res_id, vec![env], true)
                    .await;
                assert_no_pg_deadlock(&res, "store_wrapped_envelopes_batch");
            }));
        }
        // 8. create_resource_with_workspace_wrapped_dek(ws_a)
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let res_new = unique_id("res_pg_create");
            let rec = make_store_resource(&ws_a, &res_new, &unique_id("blob_new"), &owner, now);
            let wdek = make_store_team_dek(&ws_a, &res_new, &random_key_32(), &wkek_v1, 1, 1, now);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .create_resource_with_workspace_wrapped_dek(rec, wdek, false, true)
                    .await;
                assert_no_pg_deadlock(&res, "create_resource_with_workspace_wrapped_dek");
            }));
        }
        // 9. rotate_resource_workspace_wrapped_dek(ws_a, team_doc)
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = WorkspaceId::new(&ws_a).unwrap();
            let res_id = ResourceId::new(&team_doc).unwrap();
            let wdek2 =
                make_store_team_dek(&ws_a, &team_doc, &random_key_32(), &wkek_v1, 1, 2, now);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .rotate_resource_workspace_wrapped_dek(
                        &ws_id,
                        &res_id,
                        BlobId::new(unique_id("blob_td2")).unwrap(),
                        2,
                        Some(1),
                        true,
                        false,
                        true,
                        wdek2,
                        now + TimeDelta::seconds(7),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "rotate_resource_workspace_wrapped_dek");
            }));
        }
        // 10. register_device_key(bob, dev_new)
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv.register_device_key(dev_new_rec).await;
                assert_no_pg_deadlock(&res, "register_device_key");
            }));
        }
        // 11. rotate_password_hash(bob)
        {
            let b = Arc::clone(&barrier);
            let id = Arc::clone(&identity);
            let bob_uid = UserId::new(&bob).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id
                    .rotate_password_hash(PasswordRotation {
                        user_id: bob_uid,
                        expected_credentials_version: 1,
                        new_password_hash: "$argon2id$v=19$m=1024,t=1,p=1$c2FsdDI$aGFzaDI"
                            .to_owned(),
                        keep_session_id: bob_bound_id,
                        step_up_assertion_id: None,
                        now: now + TimeDelta::seconds(8),
                    })
                    .await;
                assert_no_pg_deadlock(&res, "rotate_password_hash");
            }));
        }
        // 12. bind_session_device(bob_unbound, dev_bob)
        {
            let b = Arc::clone(&barrier);
            let id = Arc::clone(&identity);
            let bob_uid = UserId::new(&bob).unwrap();
            let dev_id = dev_bob_rec.device_id.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id
                    .bind_session_device(bob_unbound_id, &bob_uid, &dev_id)
                    .await;
                assert_no_pg_deadlock(&res, "bind_session_device");
            }));
        }
        // 13. set_account_status(bob, Suspended) (Level 3b accounts FOR UPDATE)
        {
            let b = Arc::clone(&barrier);
            let id = Arc::clone(&identity);
            let bob_uid = UserId::new(&bob).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id
                    .set_account_status(
                        &bob_uid,
                        AccountStatus::Suspended,
                        now + TimeDelta::seconds(9),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "set_account_status");
            }));
        }
        // 14. create_resource_with_envelopes(ws_c, manifest, owner+bob) (H-2 L1 -> L2 -> L3b -> L4 -> L5)
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let rec = make_store_resource(
                &ws_c,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("blob_mc1"),
                &owner,
                now,
            );
            let wkek_c = random_key_32();
            let envs = vec![
                make_store_pq_envelope(
                    &ws_c,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own_rec.device_id.as_str(),
                    dev_own_kp.public_key(),
                    &wkek_c,
                    1,
                    now,
                ),
                make_store_pq_envelope(
                    &ws_c,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &bob,
                    dev_bob_rec.device_id.as_str(),
                    dev_bob_kp.public_key(),
                    &wkek_c,
                    1,
                    now,
                ),
            ];
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv.create_resource_with_envelopes(rec, envs).await;
                assert_no_pg_deadlock(&res, "manifest create_resource_with_envelopes");
            }));
        }
        // 15. revoke_account_and_all_keys(carol) (M-2 single-tx atomic L2 -> L3b -> L4 -> L5)
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let carol_uid = UserId::new(&carol).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .revoke_account_and_all_keys(&carol_uid, now + TimeDelta::seconds(10))
                    .await;
                assert_no_pg_deadlock(&res, "revoke_account_and_all_keys");
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // SQL Post-Condition 1: zero active sessions bound to revoked devices for this round.
        let bad_sessions: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM sessions s
             JOIN device_public_keys d ON d.device_id = s.device_id
             WHERE s.user_id IN ($1, $2, $3)
               AND s.revoked_at IS NULL
               AND d.status = 'revoked'",
        )
        .bind(&owner)
        .bind(&bob)
        .bind(&carol)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            bad_sessions, 0,
            "round {round}: active session bound to revoked device"
        );

        // SQL Post-Condition 2: zero active manifests where a revoked device holds a same-epoch manifest envelope.
        let bad_manifests: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM opaque_resources r
             JOIN wrapped_key_envelopes e
               ON e.workspace_id = r.workspace_id
              AND e.resource_id = r.resource_id
              AND e.key_version = r.current_key_version
             JOIN device_public_keys d ON d.device_id = e.recipient_device_id
             WHERE r.workspace_id IN ($1, $2)
               AND r.resource_id IN ('res_workspace_manifest', '__workspace_manifest__')
               AND r.wkek_epoch_status = 'active'
               AND d.status = 'revoked'",
        )
        .bind(&ws_a)
        .bind(&ws_b)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            bad_manifests, 0,
            "round {round}: active manifest with revoked device envelope at current_key_version"
        );
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_pg_toctou_fixed_point_race_revoke_vs_concurrent_manifest_share_and_rotate() {
    let pool = connect_live_pg_pool(20).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));

    for round in 0..20u32 {
        let now = Utc::now();
        let owner = unique_id(&format!("usr_toc_own_r{round}"));
        let target = unique_id(&format!("usr_toc_tgt_r{round}"));
        let ws_1 = unique_id(&format!("ws_toc1_r{round}"));
        let ws_2 = unique_id(&format!("ws_toc2_r{round}"));
        let ws_3 = unique_id(&format!("ws_toc3_r{round}"));

        identity
            .create_account(make_store_account(&owner, now))
            .await
            .unwrap();
        identity
            .create_account(make_store_account(&target, now))
            .await
            .unwrap();

        let (dev_own_rec, dev_own_kp) = make_store_pq_device(&owner, &unique_id("dev_own"), now);
        let (dev_tgt_rec, dev_tgt_kp) = make_store_pq_device(&target, &unique_id("dev_tgt"), now);
        kv.register_device_key(dev_own_rec.clone()).await.unwrap();
        kv.register_device_key(dev_tgt_rec.clone()).await.unwrap();

        let wkek_v1 = random_key_32();
        for ws in [&ws_1, &ws_2, &ws_3] {
            policy
                .upsert_role_assignment(make_store_role(
                    ws,
                    &owner,
                    WorkspaceRole::Owner,
                    &owner,
                    now,
                ))
                .await
                .unwrap();
            policy
                .upsert_role_assignment(make_store_role(
                    ws,
                    &target,
                    WorkspaceRole::Editor,
                    &owner,
                    now,
                ))
                .await
                .unwrap();
        }

        // Target starts with manifest envelopes ONLY in ws_1 and ws_2 (NOT ws_3!).
        for ws in [&ws_1, &ws_2] {
            kv.create_resource_with_envelopes(
                make_store_resource(
                    ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &unique_id("blob_m1"),
                    &owner,
                    now,
                ),
                vec![
                    make_store_pq_envelope(
                        ws,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &owner,
                        dev_own_rec.device_id.as_str(),
                        dev_own_kp.public_key(),
                        &wkek_v1,
                        1,
                        now,
                    ),
                    make_store_pq_envelope(
                        ws,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &target,
                        dev_tgt_rec.device_id.as_str(),
                        dev_tgt_kp.public_key(),
                        &wkek_v1,
                        1,
                        now,
                    ),
                ],
            )
            .await
            .unwrap();
        }
        kv.create_resource_with_envelopes(
            make_store_resource(
                &ws_3,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("blob_m3"),
                &owner,
                now,
            ),
            vec![make_store_pq_envelope(
                &ws_3,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &owner,
                dev_own_rec.device_id.as_str(),
                dev_own_kp.public_key(),
                &wkek_v1,
                1,
                now,
            )],
        )
        .await
        .unwrap();

        let barrier = Arc::new(Barrier::new(3));
        let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(3);

        // Task A: revoke_device_key (even rounds) or revoke_all_user_keys (odd rounds)
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let dev_id = dev_tgt_rec.device_id.clone();
            let uid = UserId::new(&target).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                if round % 2 == 0 {
                    let res = kv
                        .revoke_device_key(&dev_id, now + TimeDelta::seconds(1))
                        .await;
                    assert_no_pg_deadlock(&res, "toctou revoke_device_key");
                } else {
                    let res = kv
                        .revoke_all_user_keys(&uid, now + TimeDelta::seconds(1))
                        .await;
                    assert_no_pg_deadlock(&res, "toctou revoke_all_user_keys");
                }
            }));
        }

        // Task B: store_wrapped_envelopes_batch adding target device to ws_3's manifest
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = WorkspaceId::new(&ws_3).unwrap();
            let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
            let env = make_store_pq_envelope(
                &ws_3,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &target,
                dev_tgt_rec.device_id.as_str(),
                dev_tgt_kp.public_key(),
                &wkek_v1,
                1,
                now,
            );
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .store_wrapped_envelopes_batch(&ws_id, &res_id, vec![env], true)
                    .await;
                assert_no_pg_deadlock(&res, "toctou manifest share ws_3");
            }));
        }

        // Task C: rotate_resource_keys on ws_2 including target device
        {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = WorkspaceId::new(&ws_2).unwrap();
            let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
            let wkek_v2 = random_key_32();
            let envs = vec![
                make_store_pq_envelope(
                    &ws_2,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own_rec.device_id.as_str(),
                    dev_own_kp.public_key(),
                    &wkek_v2,
                    2,
                    now,
                ),
                make_store_pq_envelope(
                    &ws_2,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &target,
                    dev_tgt_rec.device_id.as_str(),
                    dev_tgt_kp.public_key(),
                    &wkek_v2,
                    2,
                    now,
                ),
            ];
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .rotate_resource_keys(
                        &ws_id,
                        &res_id,
                        BlobId::new(unique_id("blob_m2_v2")).unwrap(),
                        2,
                        Some(1),
                        envs,
                        false,
                        now + TimeDelta::seconds(2),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "toctou manifest rotate ws_2");
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // SQL Post-Condition: ZERO lost-stale TOCTOU races across all 3 workspaces!
        let lost_stale: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM opaque_resources r
             WHERE r.workspace_id IN ($1, $2, $3)
               AND r.resource_id = 'res_workspace_manifest'
               AND r.wkek_epoch_status = 'active'
               AND EXISTS (
                   SELECT 1 FROM wrapped_key_envelopes e
                   WHERE e.workspace_id = r.workspace_id
                     AND e.resource_id = r.resource_id
                     AND e.key_version = r.current_key_version
                     AND e.recipient_device_id = $4
               )",
        )
        .bind(&ws_1)
        .bind(&ws_2)
        .bind(&ws_3)
        .bind(dev_tgt_rec.device_id.as_str())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            lost_stale, 0,
            "round {round}: TOCTOU lost-stale race detected!"
        );
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_pg_concurrent_member_add_vs_manifest_rotate_atomic_roster_consistency() {
    let pool = connect_live_pg_pool(16).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));

    for round in 0..16u32 {
        let now = Utc::now();
        let owner = unique_id(&format!("usr_ser_own_r{round}"));
        let new_member = unique_id(&format!("usr_ser_new_r{round}"));
        let ws = unique_id(&format!("ws_ser_r{round}"));

        identity
            .create_account(make_store_account(&owner, now))
            .await
            .unwrap();
        identity
            .create_account(make_store_account(&new_member, now))
            .await
            .unwrap();

        let (dev_own_rec, dev_own_kp) = make_store_pq_device(&owner, &unique_id("dev_own"), now);
        let (dev_new_rec, _dev_new_kp) =
            make_store_pq_device(&new_member, &unique_id("dev_new"), now);
        kv.register_device_key(dev_own_rec.clone()).await.unwrap();
        kv.register_device_key(dev_new_rec.clone()).await.unwrap();

        policy
            .upsert_role_assignment(make_store_role(
                &ws,
                &owner,
                WorkspaceRole::Owner,
                &owner,
                now,
            ))
            .await
            .unwrap();

        let wkek_v1 = random_key_32();
        kv.create_resource_with_envelopes(
            make_store_resource(
                &ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("blob_v1"),
                &owner,
                now,
            ),
            vec![make_store_pq_envelope(
                &ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &owner,
                dev_own_rec.device_id.as_str(),
                dev_own_kp.public_key(),
                &wkek_v1,
                1,
                now,
            )],
        )
        .await
        .unwrap();

        let barrier = Arc::new(Barrier::new(2));

        // Task A: assign new workspace-level editor role to new_member via assign_role_assignment_atomic
        let pol_a = Arc::clone(&policy);
        let b_a = Arc::clone(&barrier);
        let role_req = AtomicRoleAssignmentRequest {
            actor_is_global_admin: true,
            assignment: make_store_role(&ws, &new_member, WorkspaceRole::Editor, &owner, now),
        };
        let h_assign = tokio::spawn(async move {
            b_a.wait().await;
            let res = pol_a.assign_role_assignment_atomic(role_req).await;
            assert_no_pg_deadlock(&res, "assign_role_assignment_atomic");
            res
        });

        // Task B: rotate manifest v1 -> v2 covering ONLY owner (omitting new_member's active device)
        let kv_b = Arc::clone(&kv);
        let b_b = Arc::clone(&barrier);
        let ws_id = WorkspaceId::new(&ws).unwrap();
        let m_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let wkek_v2 = random_key_32();
        let env_own_v2 = make_store_pq_envelope(
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &owner,
            dev_own_rec.device_id.as_str(),
            dev_own_kp.public_key(),
            &wkek_v2,
            2,
            now,
        );
        let h_rot = tokio::spawn(async move {
            b_b.wait().await;
            let res = kv_b
                .rotate_resource_keys(
                    &ws_id,
                    &m_id,
                    BlobId::new(unique_id("blob_v2")).unwrap(),
                    2,
                    Some(1),
                    vec![env_own_v2],
                    false,
                    now + TimeDelta::seconds(1),
                )
                .await;
            assert_no_pg_deadlock(&res, "rotate_resource_keys");
            res
        });

        let assign_res = h_assign.await.unwrap();
        let rot_res = h_rot.await.unwrap();
        assign_res.unwrap();

        let ws_id_check = WorkspaceId::new(&ws).unwrap();
        let m_id_check = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let manifest = kv
            .find_opaque_resource(&ws_id_check, &m_id_check)
            .await
            .unwrap()
            .unwrap();

        match rot_res {
            Err(ServerError::Conflict { code, .. }) => {
                assert_eq!(code, "ROTATION_ROSTER_INCOMPLETE");
                assert_eq!(manifest.current_key_version, 1);
            }
            Ok(rotated) => {
                // Rotation committed strictly BEFORE new_member's role existed;
                // now that new_member's role exists, rotating v2 -> v3 without dev_new MUST fail closed!
                assert_eq!(rotated.resource.current_key_version, 2);
                assert_eq!(manifest.current_key_version, 2);
                let wkek_v3 = random_key_32();
                let env_own_v3 = make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own_rec.device_id.as_str(),
                    dev_own_kp.public_key(),
                    &wkek_v3,
                    3,
                    now,
                );
                let retry = kv
                    .rotate_resource_keys(
                        &ws_id_check,
                        &m_id_check,
                        BlobId::new(unique_id("blob_v3")).unwrap(),
                        3,
                        Some(2),
                        vec![env_own_v3],
                        false,
                        now + TimeDelta::seconds(2),
                    )
                    .await;
                assert!(
                    matches!(
                        retry,
                        Err(ServerError::Conflict {
                            code: "ROTATION_ROSTER_INCOMPLETE",
                            ..
                        })
                    ),
                    "round {round}: post-add rotation omitting new_member must fail ROTATION_ROSTER_INCOMPLETE, got {retry:?}"
                );
            }
            Err(other) => panic!("round {round}: unexpected error from manifest rotate: {other:?}"),
        }
    }
}

// ===========================================================================
// TIER 4 — Real-World Multi-Actor Server Workflows (4 End-to-End Workflows)
// ===========================================================================

#[tokio::test]
async fn t4_workflow_departing_engineer_offboarding_across_three_workspaces() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_device_pop: true,
        ..ServerOpts::default()
    })
    .await;

    let admin = srv
        .provision_actor("admin_t401@veil.test", "AdminT401!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t401@veil.test", "AliceT401!26", false)
        .await;
    let mut bob_laptop_sess = srv
        .provision_actor("bob_t401@veil.test", "BobPassT401!26", false)
        .await;
    let bob_phone_sess = srv.login_additional_session(&bob_laptop_sess).await;
    let carol = srv
        .provision_actor("carol_t401@veil.test", "CarolT401!26", false)
        .await;
    let dave = srv
        .provision_actor("dave_t401@veil.test", "DavePassT401!26", false)
        .await;

    let dev_adm = srv.enroll_dpop_pq_device(&admin, "dev_adm_t401").await;
    let dev_a = srv.enroll_dpop_pq_device(&alice, "dev_alice_t401").await;
    let dev_b_lap = srv
        .enroll_dpop_pq_device(&bob_laptop_sess, "dev_bob_laptop_t401")
        .await;
    let dev_b_phn = srv
        .enroll_dpop_pq_device(&bob_phone_sess, "dev_bob_phone_t401")
        .await;
    let dev_c = srv.enroll_dpop_pq_device(&carol, "dev_carol_t401").await;
    let dev_d = srv.enroll_dpop_pq_device(&dave, "dev_dave_t401").await;

    let ws_eng = "ws_t401_eng";
    let ws_ops = "ws_t401_ops";
    let ws_docs = "ws_t401_docs";

    // Assign roles across all 3 workspaces via DPoP.
    let role_assignments = [
        (ws_eng, &alice.user_id, "owner"),
        (ws_eng, &bob_laptop_sess.user_id, "editor"),
        (ws_eng, &carol.user_id, "editor"),
        (ws_ops, &alice.user_id, "owner"),
        (ws_ops, &bob_laptop_sess.user_id, "editor"),
        (ws_ops, &carol.user_id, "editor"),
        (ws_docs, &alice.user_id, "owner"),
        (ws_docs, &bob_laptop_sess.user_id, "editor"),
        (ws_docs, &dave.user_id, "viewer"),
    ];
    for (ws, uid, role) in role_assignments {
        let resp = srv
            .send_dpop_request(
                Method::POST,
                &format!("/v1/policies/{ws}/roles"),
                None,
                &admin,
                true,
                &dev_adm.device_id,
                dev_adm.dpop_sk.as_ref().unwrap(),
                Some(&json!({ "user_id": uid, "role": role })),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Create manifests (v1) + real encrypted team-pool docs in all 3 workspaces.
    let wkek_eng_v1 = random_key_32();
    let wkek_ops_v1 = random_key_32();
    let wkek_docs_v1 = random_key_32();
    let dek_eng_v1 = random_key_32();
    let dek_ops_v1 = random_key_32();
    let dek_docs_v1 = random_key_32();

    for (ws, wkek, dek, extra_actor, extra_dev) in [
        (ws_eng, &wkek_eng_v1, &dek_eng_v1, &carol, &dev_c),
        (ws_ops, &wkek_ops_v1, &dek_ops_v1, &carol, &dev_c),
        (ws_docs, &wkek_docs_v1, &dek_docs_v1, &dave, &dev_d),
    ] {
        let m_resp = srv
            .send_dpop_request(
                Method::POST,
                &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
                None,
                &alice,
                true,
                &dev_a.device_id,
                dev_a.dpop_sk.as_ref().unwrap(),
                Some(&json!({
                    "current_blob_id": format!("blob_{ws}_m_v1"),
                    "key_version": 1,
                    "classification_tags": [],
                    "device_id": dev_a.device_id,
                    "envelopes": [
                        build_pq_envelope_json(&alice.user_id, &dev_a.device_id, dev_a.kp.public_key(), wkek, EnvelopeScope::Workspace, 1, format!("{ws}:a:1").as_bytes()),
                        build_pq_envelope_json(&bob_laptop_sess.user_id, &dev_b_lap.device_id, dev_b_lap.kp.public_key(), wkek, EnvelopeScope::Workspace, 1, format!("{ws}:bl:1").as_bytes()),
                        build_pq_envelope_json(&bob_phone_sess.user_id, &dev_b_phn.device_id, dev_b_phn.kp.public_key(), wkek, EnvelopeScope::Workspace, 1, format!("{ws}:bp:1").as_bytes()),
                        build_pq_envelope_json(&extra_actor.user_id, &extra_dev.device_id, extra_dev.kp.public_key(), wkek, EnvelopeScope::Workspace, 1, format!("{ws}:ex:1").as_bytes()),
                    ],
                })),
            )
            .await;
        assert_eq!(m_resp.status(), StatusCode::CREATED);

        let d_resp = srv
            .send_dpop_request(
                Method::POST,
                &format!("/v1/workspaces/{ws}/resources/res_{ws}_doc1/envelopes"),
                None,
                &alice,
                true,
                &dev_a.device_id,
                dev_a.dpop_sk.as_ref().unwrap(),
                Some(&json!({
                    "current_blob_id": format!("blob_{ws}_doc1_v1"),
                    "key_version": 1,
                    "classification_tags": [],
                    "device_id": dev_a.device_id,
                    "workspace_wrapped_dek": build_team_pool_dek_json(ws, &format!("res_{ws}_doc1"), dek, wkek, 1, 1),
                })),
            )
            .await;
        assert_eq!(d_resp.status(), StatusCode::CREATED);
    }

    // Step 2: Offboard Bob across three triggers:
    // (a) Alice revokes Bob's role in ws_eng -> MEMBER_ROLE_REVOKED
    let rev_role = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws_eng}/roles/revoke"),
            None,
            &alice,
            true,
            &dev_a.device_id,
            dev_a.dpop_sk.as_ref().unwrap(),
            Some(&json!({ "user_id": bob_laptop_sess.user_id, "workspace_only": true })),
        )
        .await;
    assert_eq!(rev_role.status(), StatusCode::OK);

    // (b) Bob's laptop is revoked -> DEVICE_REVOKED (reports affected workspaces sorted)
    let rev_lap = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/devices/{}/revoke", dev_b_lap.device_id),
            None,
            &bob_phone_sess,
            true,
            &dev_b_phn.device_id,
            dev_b_phn.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await;
    assert_eq!(rev_lap.status(), StatusCode::OK);
    let rev_lap_body: Value = rev_lap.json().await.unwrap();
    let affected_lap: HashSet<String> = rev_lap_body["affected_stale_workspace_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert!(affected_lap.contains(ws_ops) && affected_lap.contains(ws_docs));

    // (c) Admin permanently revokes Bob's account -> ACCOUNT_REVOKED
    let rev_acct = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/admin/accounts/{}/revoke", bob_laptop_sess.user_id),
            None,
            &admin,
            true,
            &dev_adm.device_id,
            dev_adm.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await;
    assert_eq!(rev_acct.status(), StatusCode::OK);

    // Step 3: Verify all 3 workspaces are stale, Bob fails closed (401/403), Carol blocked (409),
    // and Carol & Dave can still read & decrypt existing v1 team-pool docs.
    for ws in [ws_eng, ws_ops, ws_docs] {
        let m: Value = srv
            .send_dpop_request(
                Method::GET,
                &format!("/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}"),
                Some(&format!("workspace_id={ws}&device_id={}", dev_a.device_id)),
                &alice,
                true,
                &dev_a.device_id,
                dev_a.dpop_sk.as_ref().unwrap(),
                None,
            )
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(m["wkek_epoch_status"], json!("stale"));
    }

    let bob_read = srv
        .send_dpop_request(
            Method::GET,
            &format!("/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}"),
            Some(&format!(
                "workspace_id={ws_ops}&device_id={}",
                dev_b_phn.device_id
            )),
            &bob_phone_sess,
            true,
            &dev_b_phn.device_id,
            dev_b_phn.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await;
    assert!(matches!(
        bob_read.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ));
    let _ = &mut bob_laptop_sess;

    // Carol's team-pool upload in ws_eng fails 409 WKEK_EPOCH_STALE.
    let carol_blk = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws_eng}/resources/res_eng_blocked/envelopes"),
            None,
            &carol,
            true,
            &dev_c.device_id,
            dev_c.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "current_blob_id": "blob_eng_blk",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_c.device_id,
                "workspace_wrapped_dek": build_team_pool_dek_json(ws_eng, "res_eng_blocked", &random_key_32(), &wkek_eng_v1, 1, 1),
            })),
        )
        .await;
    assert_eq!(carol_blk.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&carol_blk.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    // Carol (ws_eng) & Dave (ws_docs) still read & cryptographically unwrap v1 WKEK + v1 DEK!
    for (ws, actor, dev, expected_dek) in [
        (ws_eng, &carol, &dev_c, &dek_eng_v1),
        (ws_docs, &dave, &dev_d, &dek_docs_v1),
    ] {
        let m_body: Value = srv
            .send_dpop_request(
                Method::GET,
                &format!("/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}"),
                Some(&format!("workspace_id={ws}&device_id={}", dev.device_id)),
                actor,
                true,
                &dev.device_id,
                dev.dpop_sk.as_ref().unwrap(),
                None,
            )
            .await
            .json()
            .await
            .unwrap();
        let unwrapped_wkek =
            unwrap_pq_envelope_json(&m_body["envelopes"][0], &dev.kp, EnvelopeScope::Workspace);
        let d_body: Value = srv
            .send_dpop_request(
                Method::GET,
                &format!("/v1/keys/envelopes/res_{ws}_doc1"),
                Some(&format!("workspace_id={ws}&device_id={}", dev.device_id)),
                actor,
                true,
                &dev.device_id,
                dev.dpop_sk.as_ref().unwrap(),
                None,
            )
            .await
            .json()
            .await
            .unwrap();
        let unwrapped_dek = unwrap_team_pool_dek_json(
            &d_body["workspace_wrapped_dek"],
            &unwrapped_wkek,
            ws,
            &format!("res_{ws}_doc1"),
        );
        assert_eq!(
            unwrapped_dek.try_as_slice().unwrap(),
            expected_dek.try_as_slice().unwrap()
        );
    }

    // Step 4: Alice rotates all 3 workspaces (first verifying omitting Dave in ws_docs fails ROTATION_ROSTER_INCOMPLETE).
    let wkek_eng_v2 = random_key_32();
    let wkek_ops_v2 = random_key_32();
    let wkek_docs_v2 = random_key_32();

    let bad_docs_rot = srv
        .send_dpop_request(
            Method::POST,
            "/v1/keys/rotate",
            None,
            &alice,
            true,
            &dev_a.device_id,
            dev_a.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "workspace_id": ws_docs,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": "blob_docs_m_v2_bad",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": dev_a.device_id,
                "envelopes": [build_pq_envelope_json(&alice.user_id, &dev_a.device_id, dev_a.kp.public_key(), &wkek_docs_v2, EnvelopeScope::Workspace, 2, b"docs:a:2")],
            })),
        )
        .await;
    assert_eq!(bad_docs_rot.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&bad_docs_rot.json::<Value>().await.unwrap()),
        "ROTATION_ROSTER_INCOMPLETE"
    );

    for (ws, wkek_v2, member, member_dev) in [
        (ws_eng, &wkek_eng_v2, &carol, &dev_c),
        (ws_ops, &wkek_ops_v2, &carol, &dev_c),
        (ws_docs, &wkek_docs_v2, &dave, &dev_d),
    ] {
        let rot = srv
            .send_dpop_request(
                Method::POST,
                "/v1/keys/rotate",
                None,
                &alice,
                true,
                &dev_a.device_id,
                dev_a.dpop_sk.as_ref().unwrap(),
                Some(&json!({
                    "workspace_id": ws,
                    "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                    "new_blob_id": format!("blob_{ws}_m_v2"),
                    "new_key_version": 2,
                    "expected_current_key_version": 1,
                    "device_id": dev_a.device_id,
                    "envelopes": [
                        build_pq_envelope_json(&alice.user_id, &dev_a.device_id, dev_a.kp.public_key(), wkek_v2, EnvelopeScope::Workspace, 2, format!("{ws}:a:2").as_bytes()),
                        build_pq_envelope_json(&member.user_id, &member_dev.device_id, member_dev.kp.public_key(), wkek_v2, EnvelopeScope::Workspace, 2, format!("{ws}:m:2").as_bytes()),
                    ],
                })),
            )
            .await;
        assert_eq!(rot.status(), StatusCode::OK);
    }

    // Step 5: Carol creates v2 doc in ws_eng & Alice creates v2 doc in ws_docs; Carol & Dave unwrap WKEK(v2) & decrypt.
    let dek_eng_v2 = random_key_32();
    let create_v2 = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws_eng}/resources/res_eng_doc2/envelopes"),
            None,
            &carol,
            true,
            &dev_c.device_id,
            dev_c.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "current_blob_id": "blob_eng_doc2_v1",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_c.device_id,
                "workspace_wrapped_dek": build_team_pool_dek_json(ws_eng, "res_eng_doc2", &dek_eng_v2, &wkek_eng_v2, 2, 1),
            })),
        )
        .await;
    assert_eq!(create_v2.status(), StatusCode::CREATED);

    let dek_docs_v2 = random_key_32();
    let create_docs_v2 = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws_docs}/resources/res_docs_doc2/envelopes"),
            None,
            &alice,
            true,
            &dev_a.device_id,
            dev_a.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "current_blob_id": "blob_docs_doc2_v1",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_a.device_id,
                "workspace_wrapped_dek": build_team_pool_dek_json(ws_docs, "res_docs_doc2", &dek_docs_v2, &wkek_docs_v2, 2, 1),
            })),
        )
        .await;
    assert_eq!(create_docs_v2.status(), StatusCode::CREATED);

    // Dave unwraps WKEK(v2) in ws_docs and decrypts res_docs_doc2 DEK.
    let dave_m2: Value = srv
        .send_dpop_request(
            Method::GET,
            &format!("/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}"),
            Some(&format!(
                "workspace_id={ws_docs}&device_id={}",
                dev_d.device_id
            )),
            &dave,
            true,
            &dev_d.device_id,
            dev_d.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(dave_m2["wkek_epoch_status"], json!("active"));
    let dave_wkek_v2 = unwrap_pq_envelope_json(
        &dave_m2["envelopes"][0],
        &dev_d.kp,
        EnvelopeScope::Workspace,
    );
    let dave_doc2: Value = srv
        .send_dpop_request(
            Method::GET,
            "/v1/keys/envelopes/res_docs_doc2",
            Some(&format!(
                "workspace_id={ws_docs}&device_id={}",
                dev_d.device_id
            )),
            &dave,
            true,
            &dev_d.device_id,
            dev_d.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    let unwrapped_docs_dek = unwrap_team_pool_dek_json(
        &dave_doc2["workspace_wrapped_dek"],
        &dave_wkek_v2,
        ws_docs,
        "res_docs_doc2",
    );
    assert_eq!(
        unwrapped_docs_dek.try_as_slice().unwrap(),
        dek_docs_v2.try_as_slice().unwrap()
    );

    let _ = srv.verify_full_audit_chain().await;
}

#[tokio::test]
async fn t4_workflow_compromised_laptop_revocation_during_active_team_editing() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_device_pop: true,
        ..ServerOpts::default()
    })
    .await;
    let admin = srv
        .provision_actor("admin_t402@veil.test", "AdminT402!26", true)
        .await;
    let alice_laptop = srv
        .provision_actor("alice_t402@veil.test", "AliceT402!26", false)
        .await;
    let mut alice_phone = srv.login_additional_session(&alice_laptop).await;
    let bob = srv
        .provision_actor("bob_t402@veil.test", "BobPassT402!26", false)
        .await;

    let dev_adm = srv.enroll_dpop_pq_device(&admin, "dev_adm_t402").await;
    let dev_lap = srv
        .enroll_dpop_pq_device(&alice_laptop, "dev_alice_laptop_t402")
        .await;
    let dev_phn = srv
        .enroll_dpop_pq_device(&alice_phone, "dev_alice_phone_t402")
        .await;
    let dev_bob = srv
        .enroll_dpop_pq_device(&bob, "dev_bob_workstation_t402")
        .await;

    let ws = "ws_t402_q4";
    for (uid, role) in [(&alice_laptop.user_id, "owner"), (&bob.user_id, "editor")] {
        let resp = srv
            .send_dpop_request(
                Method::POST,
                &format!("/v1/policies/{ws}/roles"),
                None,
                &admin,
                true,
                &dev_adm.device_id,
                dev_adm.dpop_sk.as_ref().unwrap(),
                Some(&json!({ "user_id": uid, "role": role })),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    let wkek_v1 = random_key_32();
    let dek_v1 = random_key_32();
    assert_eq!(
        srv.send_dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
            None,
            &alice_phone,
            true,
            &dev_phn.device_id,
            dev_phn.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "current_blob_id": "blob_q4_m_v1",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_phn.device_id,
                "envelopes": [
                    build_pq_envelope_json(&alice_laptop.user_id, &dev_lap.device_id, dev_lap.kp.public_key(), &wkek_v1, EnvelopeScope::Workspace, 1, b"q4:lap:1"),
                    build_pq_envelope_json(&alice_phone.user_id, &dev_phn.device_id, dev_phn.kp.public_key(), &wkek_v1, EnvelopeScope::Workspace, 1, b"q4:phn:1"),
                    build_pq_envelope_json(&bob.user_id, &dev_bob.device_id, dev_bob.kp.public_key(), &wkek_v1, EnvelopeScope::Workspace, 1, b"q4:bob:1"),
                ],
            })),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.send_dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws}/resources/res_q4_plan/envelopes"),
            None,
            &bob,
            true,
            &dev_bob.device_id,
            dev_bob.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "current_blob_id": "blob_q4_plan_v1",
                "key_version": 1,
                "classification_tags": [],
                "device_id": dev_bob.device_id,
                "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_q4_plan", &dek_v1, &wkek_v1, 1, 1),
            })),
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Step 2: Laptop is stolen; Alice signs revocation from her phone with fresh TOTP + DPoP.
    srv.fresh_step_up(&mut alice_phone).await;
    let rev_lap = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/devices/{}/revoke", dev_lap.device_id),
            None,
            &alice_phone,
            true,
            &dev_phn.device_id,
            dev_phn.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await;
    assert_eq!(rev_lap.status(), StatusCode::OK);

    // Step 3: Stolen laptop's unexpired Bearer+DPoP session immediately fails 401/403.
    let laptop_read = srv
        .send_dpop_request(
            Method::GET,
            "/v1/keys/envelopes/res_q4_plan",
            Some(&format!(
                "workspace_id={ws}&device_id={}",
                dev_lap.device_id
            )),
            &alice_laptop,
            true,
            &dev_lap.device_id,
            dev_lap.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await;
    assert!(matches!(
        laptop_read.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ));

    // Step 4: Bob's edit/save on res_q4_plan (v1 -> v2 at wk_version=1) fails 409 WKEK_EPOCH_STALE,
    // while Bob's read still succeeds with wkek_epoch_status == "stale".
    let dek_v2 = random_key_32();
    let bob_save_blk = srv
        .send_dpop_request(
            Method::POST,
            "/v1/keys/rotate",
            None,
            &bob,
            true,
            &dev_bob.device_id,
            dev_bob.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": "res_q4_plan",
                "new_blob_id": "blob_q4_plan_v2",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": dev_bob.device_id,
                "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_q4_plan", &dek_v2, &wkek_v1, 1, 2),
            })),
        )
        .await;
    assert_eq!(bob_save_blk.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&bob_save_blk.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    let bob_read: Value = srv
        .send_dpop_request(
            Method::GET,
            "/v1/keys/envelopes/res_q4_plan",
            Some(&format!(
                "workspace_id={ws}&device_id={}",
                dev_bob.device_id
            )),
            &bob,
            true,
            &dev_bob.device_id,
            dev_bob.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_read["wkek_epoch_status"], json!("stale"));

    // Step 5: Alice unwraps WKEK(v1) on phone, rotates manifest v1 -> v2 for [phone, bob].
    let phn_m1: Value = srv
        .send_dpop_request(
            Method::GET,
            &format!("/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}"),
            Some(&format!(
                "workspace_id={ws}&device_id={}",
                dev_phn.device_id
            )),
            &alice_phone,
            true,
            &dev_phn.device_id,
            dev_phn.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    let unwrapped_v1 = unwrap_pq_envelope_json(
        &phn_m1["envelopes"][0],
        &dev_phn.kp,
        EnvelopeScope::Workspace,
    );
    assert_eq!(
        unwrapped_v1.try_as_slice().unwrap(),
        wkek_v1.try_as_slice().unwrap()
    );

    let wkek_v2 = random_key_32();
    let rot_m = srv
        .send_dpop_request(
            Method::POST,
            "/v1/keys/rotate",
            None,
            &alice_phone,
            true,
            &dev_phn.device_id,
            dev_phn.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": "blob_q4_m_v2",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": dev_phn.device_id,
                "envelopes": [
                    build_pq_envelope_json(&alice_phone.user_id, &dev_phn.device_id, dev_phn.kp.public_key(), &wkek_v2, EnvelopeScope::Workspace, 2, b"q4:phn:2"),
                    build_pq_envelope_json(&bob.user_id, &dev_bob.device_id, dev_bob.kp.public_key(), &wkek_v2, EnvelopeScope::Workspace, 2, b"q4:bob:2"),
                ],
            })),
        )
        .await;
    assert_eq!(rot_m.status(), StatusCode::OK);

    // Step 6: Bob unwraps WKEK(v2), re-wraps DEK(v2) under WKEK(v2), saves res_q4_plan v2 -> 200 OK.
    let bob_m2: Value = srv
        .send_dpop_request(
            Method::GET,
            &format!("/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}"),
            Some(&format!(
                "workspace_id={ws}&device_id={}",
                dev_bob.device_id
            )),
            &bob,
            true,
            &dev_bob.device_id,
            dev_bob.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(bob_m2["wkek_epoch_status"], json!("active"));
    let bob_wkek_v2 = unwrap_pq_envelope_json(
        &bob_m2["envelopes"][0],
        &dev_bob.kp,
        EnvelopeScope::Workspace,
    );

    let bob_save_ok = srv
        .send_dpop_request(
            Method::POST,
            "/v1/keys/rotate",
            None,
            &bob,
            true,
            &dev_bob.device_id,
            dev_bob.dpop_sk.as_ref().unwrap(),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": "res_q4_plan",
                "new_blob_id": "blob_q4_plan_v2",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": dev_bob.device_id,
                "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_q4_plan", &dek_v2, &bob_wkek_v2, 2, 2),
            })),
        )
        .await;
    assert_eq!(bob_save_ok.status(), StatusCode::OK);

    // Alice's phone reads & decrypts res_q4_plan v2; stolen laptop still denied.
    let phn_doc2: Value = srv
        .send_dpop_request(
            Method::GET,
            "/v1/keys/envelopes/res_q4_plan",
            Some(&format!(
                "workspace_id={ws}&device_id={}",
                dev_phn.device_id
            )),
            &alice_phone,
            true,
            &dev_phn.device_id,
            dev_phn.dpop_sk.as_ref().unwrap(),
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    let phn_dek2 = unwrap_team_pool_dek_json(
        &phn_doc2["workspace_wrapped_dek"],
        &wkek_v2,
        ws,
        "res_q4_plan",
    );
    assert_eq!(
        phn_dek2.try_as_slice().unwrap(),
        dek_v2.try_as_slice().unwrap()
    );

    let _ = srv.verify_full_audit_chain().await;
}

#[tokio::test]
async fn t4_workflow_strict_pq_upgrade_campaign_blocked_by_legacy_device() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: Some(true),
    })
    .await;
    let admin = srv
        .provision_actor("admin_t403@veil.test", "AdminT403!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t403@veil.test", "AliceT403!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t403@veil.test", "BobPassT403!26", false)
        .await;
    let carol = srv
        .provision_actor("carol_t403@veil.test", "CarolT403!26", false)
        .await;

    let dev_a_pq = srv.enroll_pq_device(&alice, "dev_alice_pq_t403").await;
    let dev_b_pq = srv.enroll_pq_device(&bob, "dev_bob_pq_t403").await;
    let dev_b_legacy = srv
        .enroll_classical_device(&bob, "dev_bob_legacy_tablet_t403")
        .await;
    let dev_c_pq = srv.enroll_pq_device(&carol, "dev_carol_pq_t403").await;

    let ws = "ws_t403_pq_campaign";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;
    srv.assign_role(&admin, ws, &carol.user_id, "viewer").await;

    // Step 1: Mixed mode v1 (all_active_envelopes_pq_hybrid == false)
    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a_pq.device_id,
            "blob_t403_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a_pq.device_id,
                    dev_a_pq.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t403:a:1"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_pq.device_id,
                    dev_b_pq.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t403:bpq:1"
                ),
                build_classical_envelope_json(
                    &bob.user_id,
                    &dev_b_legacy.device_id,
                    dev_b_legacy.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t403:bleg:1"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c_pq.device_id,
                    dev_c_pq.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t403:c:1"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let m1: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a_pq.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(m1["all_active_envelopes_pq_hybrid"], json!(false));

    // Step 2: Strict-PQ rotation fails with 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION naming dev_bob_legacy_tablet_t403
    let wkek_v2 = random_key_32();
    let pq_blk = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a_pq.device_id,
            "blob_t403_v2",
            2,
            1,
            Some(true),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a_pq.device_id,
                    dev_a_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t403:a:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_pq.device_id,
                    dev_b_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t403:bpq:2",
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c_pq.device_id,
                    dev_c_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t403:c:2",
                ),
            ],
        )
        .await;
    assert_eq!(pq_blk.status(), StatusCode::CONFLICT);
    let pq_blk_body: Value = pq_blk.json().await.unwrap();
    assert_eq!(
        extract_error_code(&pq_blk_body),
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );
    assert!(extract_error_message(&pq_blk_body).contains(&dev_b_legacy.device_id));

    // Step 3: Bob revokes legacy tablet -> affected_stale_workspace_ids == [ws], team-pool writes paused
    let rev: Value = srv
        .revoke_device(&bob, &dev_b_legacy.device_id)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(rev["affected_stale_workspace_ids"], json!([ws]));
    let paused = srv
        .create_team_pool_doc(
            &bob,
            ws,
            "res_t403_paused",
            &dev_b_pq.device_id,
            "blob_paused",
            build_team_pool_dek_json(ws, "res_t403_paused", &random_key_32(), &wkek_v1, 1, 1),
        )
        .await;
    assert_eq!(paused.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&paused.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );

    // Step 4: Alice accidentally omits Carol -> 409 ROTATION_ROSTER_INCOMPLETE
    let inc = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a_pq.device_id,
            "blob_t403_v2_inc",
            2,
            1,
            Some(true),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a_pq.device_id,
                    dev_a_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t403:a:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_pq.device_id,
                    dev_b_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t403:bpq:2",
                ),
            ],
        )
        .await;
    assert_eq!(inc.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&inc.json::<Value>().await.unwrap()),
        "ROTATION_ROSTER_INCOMPLETE"
    );

    // Step 5: 100% PQ-hybrid rotation succeeds -> active + all_active_envelopes_pq_hybrid == true
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a_pq.device_id,
            "blob_t403_v2_ok",
            2,
            1,
            Some(true),
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a_pq.device_id,
                    dev_a_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t403:a:2"
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b_pq.device_id,
                    dev_b_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t403:bpq:2"
                ),
                build_pq_envelope_json(
                    &carol.user_id,
                    &dev_c_pq.device_id,
                    dev_c_pq.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t403:c:2"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );
    let m2: Value = srv
        .get_envelopes(
            &carol,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_c_pq.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(m2["wkek_epoch_status"], json!("active"));
    assert_eq!(m2["all_active_envelopes_pq_hybrid"], json!(true));
    let carol_wkek_v2 =
        unwrap_pq_envelope_json(&m2["envelopes"][0], &dev_c_pq.kp, EnvelopeScope::Workspace);

    // Step 6: Bob uploads team-pool doc at wk_version=2 & Carol retrieves & decrypts it.
    let dek_v2 = random_key_32();
    assert_eq!(
        srv.create_team_pool_doc(
            &bob,
            ws,
            "res_t403_pq_doc",
            &dev_b_pq.device_id,
            "blob_t403_pq_doc",
            build_team_pool_dek_json(ws, "res_t403_pq_doc", &dek_v2, &wkek_v2, 2, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let carol_doc: Value = srv
        .get_envelopes(&carol, ws, "res_t403_pq_doc", &dev_c_pq.device_id, None)
        .await
        .json()
        .await
        .unwrap();
    let unwrapped_dek = unwrap_team_pool_dek_json(
        &carol_doc["workspace_wrapped_dek"],
        &carol_wkek_v2,
        ws,
        "res_t403_pq_doc",
    );
    assert_eq!(
        unwrapped_dek.try_as_slice().unwrap(),
        dek_v2.try_as_slice().unwrap()
    );

    let _ = srv.verify_full_audit_chain().await;
}

#[tokio::test]
async fn t4_workflow_admin_account_suspension_and_permanent_revocation_multi_workspace_recovery() {
    let srv = StaleWkekTestServer::spawn(ServerOpts::default()).await;
    let admin = srv
        .provision_actor("admin_t404@veil.test", "AdminT404!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t404@veil.test", "AliceT404!26", false)
        .await;
    let grace = srv
        .provision_actor("grace_t404@veil.test", "GraceT404!26", false)
        .await;
    let eve = srv
        .provision_actor("eve_t404@veil.test", "EvePassT404!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_a1_t404").await;
    let dev_g1 = srv.enroll_pq_device(&grace, "dev_g1_t404").await;
    let dev_e1 = srv.enroll_pq_device(&eve, "dev_e1_t404").await;

    let ws_alpha = "ws_t404_alpha";
    let ws_beta = "ws_t404_beta";
    let ws_gamma = "ws_t404_gamma";

    srv.assign_role(&admin, ws_alpha, &alice.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_alpha, &eve.user_id, "editor")
        .await;
    srv.assign_role(&admin, ws_beta, &grace.user_id, "owner")
        .await;
    srv.assign_role(&admin, ws_beta, &eve.user_id, "editor")
        .await;
    srv.assign_role(&admin, ws_gamma, &alice.user_id, "owner")
        .await;

    let wkek_a1 = random_key_32();
    let wkek_b1 = random_key_32();
    let wkek_g1 = random_key_32();

    assert_eq!(
        srv.create_manifest(
            &alice,
            ws_alpha,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_alpha_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_a1,
                    EnvelopeScope::Workspace,
                    1,
                    b"alpha:a:1"
                ),
                build_pq_envelope_json(
                    &eve.user_id,
                    &dev_e1.device_id,
                    dev_e1.kp.public_key(),
                    &wkek_a1,
                    EnvelopeScope::Workspace,
                    1,
                    b"alpha:e:1"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_manifest(
            &grace,
            ws_beta,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_g1.device_id,
            "blob_beta_v1",
            vec![
                build_pq_envelope_json(
                    &grace.user_id,
                    &dev_g1.device_id,
                    dev_g1.kp.public_key(),
                    &wkek_b1,
                    EnvelopeScope::Workspace,
                    1,
                    b"beta:g:1"
                ),
                build_pq_envelope_json(
                    &eve.user_id,
                    &dev_e1.device_id,
                    dev_e1.kp.public_key(),
                    &wkek_b1,
                    EnvelopeScope::Workspace,
                    1,
                    b"beta:e:1"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws_gamma,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_gamma_v1",
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a1.device_id,
                dev_a1.kp.public_key(),
                &wkek_g1,
                EnvelopeScope::Workspace,
                1,
                b"gamma:a:1",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Step 2: Admin suspends Eve -> Eve's active session immediately fails 401/403.
    assert_eq!(
        srv.client
            .post(srv.url(&format!("/v1/admin/accounts/{}/suspend", eve.user_id)))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let eve_probe = srv
        .get_envelopes(
            &eve,
            ws_alpha,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_e1.device_id,
            None,
        )
        .await;
    assert!(matches!(
        eve_probe.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ));

    // Step 3: Admin permanently revokes Eve -> affected_stale_workspace_ids == ["ws_t404_alpha", "ws_t404_beta"].
    let rev_eve = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{}/revoke", eve.user_id)))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_eve.status(), StatusCode::OK);
    let rev_eve_body: Value = rev_eve.json().await.unwrap();
    assert_eq!(
        rev_eve_body["affected_stale_workspace_ids"],
        json!([ws_alpha, ws_beta])
    );

    // Step 4: ws_alpha & ws_beta block team-pool writes & manifest /share; ws_gamma remains active!
    let dev_a2 = srv.enroll_pq_device(&alice, "dev_a2_t404").await;
    assert_eq!(
        extract_error_code(
            &srv.create_team_pool_doc(
                &alice,
                ws_alpha,
                "res_alpha_blk",
                &dev_a1.device_id,
                "blob_alpha_blk",
                build_team_pool_dek_json(
                    ws_alpha,
                    "res_alpha_blk",
                    &random_key_32(),
                    &wkek_a1,
                    1,
                    1
                ),
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        ),
        "WKEK_EPOCH_STALE"
    );
    assert_eq!(
        extract_error_code(
            &srv.share_envelopes(
                &alice,
                ws_alpha,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &dev_a1.device_id,
                vec![build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_a1,
                    EnvelopeScope::Workspace,
                    1,
                    b"alpha:a2:1"
                )],
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        ),
        "WKEK_EPOCH_STALE"
    );
    assert_eq!(
        extract_error_code(
            &srv.create_team_pool_doc(
                &grace,
                ws_beta,
                "res_beta_blk",
                &dev_g1.device_id,
                "blob_beta_blk",
                build_team_pool_dek_json(ws_beta, "res_beta_blk", &random_key_32(), &wkek_b1, 1, 1),
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        ),
        "WKEK_EPOCH_STALE"
    );

    // ws_gamma accepts writes uninterrupted!
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws_gamma,
            "res_gamma_ok",
            &dev_a1.device_id,
            "blob_gamma_ok",
            build_team_pool_dek_json(ws_gamma, "res_gamma_ok", &random_key_32(), &wkek_g1, 1, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Step 5: Alice rotates ws_alpha (covering dev_a1 + dev_a2) and Grace rotates ws_beta (covering dev_g1) -> both active!
    let wkek_a2 = random_key_32();
    let wkek_b2 = random_key_32();
    assert_eq!(
        srv.rotate_manifest(
            &alice,
            ws_alpha,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_alpha_v2",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_a2,
                    EnvelopeScope::Workspace,
                    2,
                    b"alpha:a1:2"
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_a2,
                    EnvelopeScope::Workspace,
                    2,
                    b"alpha:a2:2"
                ),
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        srv.rotate_manifest(
            &grace,
            ws_beta,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_g1.device_id,
            "blob_beta_v2",
            2,
            1,
            None,
            vec![build_pq_envelope_json(
                &grace.user_id,
                &dev_g1.device_id,
                dev_g1.kp.public_key(),
                &wkek_b2,
                EnvelopeScope::Workspace,
                2,
                b"beta:g1:2",
            )],
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Both recovered workspaces now accept new team-pool writes at wk_version=2.
    assert_eq!(
        srv.create_team_pool_doc(
            &alice,
            ws_alpha,
            "res_alpha_v2",
            &dev_a1.device_id,
            "blob_alpha_doc_v2",
            build_team_pool_dek_json(ws_alpha, "res_alpha_v2", &random_key_32(), &wkek_a2, 2, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.create_team_pool_doc(
            &grace,
            ws_beta,
            "res_beta_v2",
            &dev_g1.device_id,
            "blob_beta_doc_v2",
            build_team_pool_dek_json(ws_beta, "res_beta_v2", &random_key_32(), &wkek_b2, 2, 1),
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Verify full HTTP audit log passes verify_audit_chain!
    let audit_resp = srv
        .client
        .get(srv.url("/v1/admin/audit-log"))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_body: Value = audit_resp.json().await.unwrap();
    let entries: Vec<AuditLogEntry> =
        serde_json::from_value(audit_body["entries"].clone()).unwrap();
    verify_audit_chain(&entries).unwrap();
    assert!(
        entries.len() >= 5,
        "expected comprehensive audit trail entries, got {}",
        entries.len()
    );
}

// ===========================================================================
// TIER 5 — Adversarial Manifest Rotation Smuggling, Classical Downgrade &
//          Strict-PQ Precedence Tests (InMemory, Every CI OS)
// ===========================================================================

#[tokio::test]
async fn t5_manifest_rotate_strict_pq_classical_wrap_and_device_smuggling_reject_atomically() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: Some(true),
    })
    .await;
    let admin = srv
        .provision_actor("admin_t501@veil.test", "AdminT501!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t501@veil.test", "AliceT501!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t501@veil.test", "BobPassT501!26", false)
        .await;
    let mallory = srv
        .provision_actor("mallory_t501@veil.test", "MalloryT501!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_t501_a1").await;
    let dev_a_rev = srv.enroll_pq_device(&alice, "dev_t501_a_rev").await;
    let dev_b1 = srv.enroll_pq_device(&bob, "dev_t501_b1").await;
    let dev_m1 = srv.enroll_pq_device(&mallory, "dev_t501_m1").await;

    let ws = "ws_t501_smuggling";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t501_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t501:a1:1",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a_rev.device_id,
                    dev_a_rev.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t501:arev:1",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t501:b1:1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Revoke Alice's second device -> manifest v1 is now stale; remaining active roster is 100% PQ (dev_a1 + dev_b1).
    assert_eq!(
        srv.revoke_device(&alice, &dev_a_rev.device_id)
            .await
            .status(),
        StatusCode::OK
    );

    let wkek_v2 = random_key_32();

    // (a) Pure-PQ active roster + require_pq: true + classical wrap on dev_a1 -> 400 PQ_HYBRID_KEM_REQUIRED
    let resp_a = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t501_m_v2_a",
            2,
            1,
            Some(true),
            vec![
                build_classical_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    &dev_a1.kp.public_key().x25519,
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:a1_cls:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:b1:2",
                ),
            ],
        )
        .await;
    assert_eq!(resp_a.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        extract_error_code(&resp_a.json::<Value>().await.unwrap()),
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // (b) Device-ownership spoofing: recipient_user_id = alice, recipient_device_id = dev_m1 -> 409 DEVICE_OWNERSHIP_MISMATCH
    let resp_b = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t501_m_v2_b",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_m1.device_id,
                    dev_m1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:spoof:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:b1:2",
                ),
            ],
        )
        .await;
    assert_eq!(resp_b.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&resp_b.json::<Value>().await.unwrap()),
        "DEVICE_OWNERSHIP_MISMATCH"
    );

    // (c) Revoked-device smuggling: include dev_a_rev alongside dev_a1 and dev_b1 -> 409 DEVICE_KEY_REVOKED
    let resp_c = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t501_m_v2_c",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:a1:2",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a_rev.device_id,
                    dev_a_rev.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:arev:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:b1:2",
                ),
            ],
        )
        .await;
    assert_eq!(resp_c.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&resp_c.json::<Value>().await.unwrap()),
        "DEVICE_KEY_REVOKED"
    );

    // (d) Nonexistent device `dev_ghost_999` under Alice -> 404 Not Found
    let resp_d = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t501_m_v2_d",
            2,
            1,
            None,
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:a1:2",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    "dev_ghost_999",
                    dev_a1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:ghost:2",
                ),
                build_pq_envelope_json(
                    &bob.user_id,
                    &dev_b1.device_id,
                    dev_b1.kp.public_key(),
                    &wkek_v2,
                    EnvelopeScope::Workspace,
                    2,
                    b"t501:b1:2",
                ),
            ],
        )
        .await;
    assert_eq!(resp_d.status(), StatusCode::NOT_FOUND);

    // (e) Verify after all 4 rejections that manifest remains at current_key_version == 1 & stale.
    let still_v1: Value = srv
        .get_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            None,
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(still_v1["current_key_version"], json!(1));
    assert_eq!(still_v1["wkek_epoch_status"], json!("stale"));

    // (f) Non-manifest restricted doc `POST /v1/keys/rotate` with `require_pq: true` + classical wrap
    //     under `VEIL_REQUIRE_PQ_HYBRID_KEM=false` -> 400 PQ_HYBRID_KEM_REQUIRED.
    let doc_id = "res_t501_restricted_doc";
    let dek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            doc_id,
            &dev_a1.device_id,
            "blob_t501_doc_v1",
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_a1.device_id,
                dev_a1.kp.public_key(),
                &dek_v1,
                EnvelopeScope::File,
                1,
                b"t501:doc:1",
            )],
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let dek_v2 = random_key_32();
    let resp_f = srv
        .rotate_manifest(
            &alice,
            ws,
            doc_id,
            &dev_a1.device_id,
            "blob_t501_doc_v2",
            2,
            1,
            Some(true),
            vec![build_classical_envelope_json(
                &alice.user_id,
                &dev_a1.device_id,
                &dev_a1.kp.public_key().x25519,
                &dek_v2,
                EnvelopeScope::File,
                2,
                b"t501:doc_cls:2",
            )],
        )
        .await;
    assert_eq!(resp_f.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        extract_error_code(&resp_f.json::<Value>().await.unwrap()),
        "PQ_HYBRID_KEM_REQUIRED"
    );
}

#[tokio::test]
async fn t5_stale_manifest_share_under_server_require_pq_returns_400_before_409_stale() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_device_pop: false,
        require_pq_hybrid_kem: true,
        enforce_stale_wkek_on_revocation: Some(true),
    })
    .await;
    let admin = srv
        .provision_actor("admin_t502@veil.test", "AdminT502!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_t502@veil.test", "AliceT502!26", false)
        .await;
    let bob = srv
        .provision_actor("bob_t502@veil.test", "BobPassT502!26", false)
        .await;

    let dev_a1 = srv.enroll_pq_device(&alice, "dev_t502_a1").await;
    let dev_a2 = srv.enroll_pq_device(&alice, "dev_t502_a2").await;
    let dev_b1 = srv.enroll_pq_device(&bob, "dev_t502_b1").await;

    let ws = "ws_t502_stale_share_pq";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    srv.assign_role(&admin, ws, &bob.user_id, "editor").await;

    let wkek_v1 = random_key_32();
    assert_eq!(
        srv.create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            "blob_t502_m_v1",
            vec![
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a1.device_id,
                    dev_a1.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t502:a1:1",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_a2.device_id,
                    dev_a2.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"t502:a2:1",
                ),
            ],
        )
        .await
        .status(),
        StatusCode::CREATED
    );

    // Revoke Alice's second device so the workspace manifest transitions active -> stale.
    assert_eq!(
        srv.revoke_device(&alice, &dev_a2.device_id).await.status(),
        StatusCode::OK
    );

    // (i) Classical envelope on stale manifest `/share` under VEIL_REQUIRE_PQ_HYBRID_KEM=true
    //     MUST return 400 PQ_HYBRID_KEM_REQUIRED strictly before 409 WKEK_EPOCH_STALE.
    let share_classical = srv
        .share_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            vec![build_classical_envelope_json(
                &bob.user_id,
                &dev_b1.device_id,
                &dev_b1.kp.public_key().x25519,
                &wkek_v1,
                EnvelopeScope::Workspace,
                1,
                b"t502:b1_cls:1",
            )],
        )
        .await;
    assert_eq!(share_classical.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        extract_error_code(&share_classical.json::<Value>().await.unwrap()),
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // (ii) Valid PQ-hybrid envelope on stale manifest `/share` MUST fail closed with 409 WKEK_EPOCH_STALE.
    let share_pq = srv
        .share_envelopes(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_a1.device_id,
            vec![build_pq_envelope_json(
                &bob.user_id,
                &dev_b1.device_id,
                dev_b1.kp.public_key(),
                &wkek_v1,
                EnvelopeScope::Workspace,
                1,
                b"t502:b1_pq:1",
            )],
        )
        .await;
    assert_eq!(share_pq.status(), StatusCode::CONFLICT);
    assert_eq!(
        extract_error_code(&share_pq.json::<Value>().await.unwrap()),
        "WKEK_EPOCH_STALE"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t5_pg_h1_manifest_rotate_strict_pq_races_register_device_and_suspend_account() {
    let pool = connect_live_pg_pool(16).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
    let now = Utc::now();

    for round in 0..8usize {
        let ws = unique_id(&format!("ws_h1_r{round}"));
        let owner = unique_id(&format!("usr_h1_own_r{round}"));
        let bob = unique_id(&format!("usr_h1_bob_r{round}"));
        for u in [&owner, &bob] {
            identity
                .create_account(make_store_account(u, now))
                .await
                .unwrap();
        }
        policy
            .upsert_role_assignment(make_store_role(
                &ws,
                &owner,
                WorkspaceRole::Owner,
                &owner,
                now,
            ))
            .await
            .unwrap();
        policy
            .upsert_role_assignment(make_store_role(
                &ws,
                &bob,
                WorkspaceRole::Editor,
                &owner,
                now,
            ))
            .await
            .unwrap();

        let (dev_own_rec, dev_own_kp) = make_store_pq_device(&owner, &unique_id("dev_h1_own"), now);
        let (dev_bob_rec, dev_bob_kp) = make_store_pq_device(&bob, &unique_id("dev_h1_bob"), now);
        kv.register_device_key(dev_own_rec.clone()).await.unwrap();
        kv.register_device_key(dev_bob_rec.clone()).await.unwrap();

        let wkek_v1 = random_key_32();
        kv.create_resource_with_envelopes(
            make_store_resource(
                &ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("blob_h1_m1"),
                &owner,
                now,
            ),
            vec![
                make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own_rec.device_id.as_str(),
                    dev_own_kp.public_key(),
                    &wkek_v1,
                    1,
                    now,
                ),
                make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &bob,
                    dev_bob_rec.device_id.as_str(),
                    dev_bob_kp.public_key(),
                    &wkek_v1,
                    1,
                    now,
                ),
            ],
        )
        .await
        .unwrap();

        // Prepare a classical x25519 device AND a second PQ device for Bob to race against strict-PQ rotate.
        let bob_classic_sk = x25519_dalek::StaticSecret::from([0x5Au8; 32]);
        let bob_classic_pk = x25519_dalek::PublicKey::from(&bob_classic_sk);
        let bob_classic_rec = DevicePublicKeyRecord {
            device_id: DeviceId::new(unique_id("dev_h1_cls")).unwrap(),
            user_id: UserId::new(&bob).unwrap(),
            public_key_x25519: bob_classic_pk.to_bytes(),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: Some("h1-classic".to_owned()),
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        };
        let (bob_pq2_rec, _bob_pq2_kp) = make_store_pq_device(&bob, &unique_id("dev_h1_pq2"), now);

        let barrier = Arc::new(Barrier::new(4));
        let wkek_v2 = random_key_32();
        let ws_id = WorkspaceId::new(&ws).unwrap();
        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

        let h_rot = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = ws_id.clone();
            let manifest_res_id = manifest_res_id.clone();
            let envs = vec![
                make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own_rec.device_id.as_str(),
                    dev_own_kp.public_key(),
                    &wkek_v2,
                    2,
                    now,
                ),
                make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &bob,
                    dev_bob_rec.device_id.as_str(),
                    dev_bob_kp.public_key(),
                    &wkek_v2,
                    2,
                    now,
                ),
            ];
            tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .rotate_resource_keys(
                        &ws_id,
                        &manifest_res_id,
                        BlobId::new(unique_id("blob_h1_m2")).unwrap(),
                        2,
                        Some(1),
                        envs,
                        true, // strict_pq = true
                        now + TimeDelta::seconds(1),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "h1 manifest rotate strict_pq");
                res
            })
        };
        let h_cls = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.register_device_key(bob_classic_rec).await;
                assert_no_pg_deadlock(&res, "h1 register classical device");
            })
        };
        let h_pq2 = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.register_device_key(bob_pq2_rec).await;
                assert_no_pg_deadlock(&res, "h1 register pq2 device");
            })
        };
        let h_susp = {
            let b = Arc::clone(&barrier);
            let id = Arc::clone(&identity);
            let bob_uid = UserId::new(&bob).unwrap();
            tokio::spawn(async move {
                b.wait().await;
                let res = id
                    .set_account_status(
                        &bob_uid,
                        AccountStatus::Suspended,
                        now + TimeDelta::seconds(2),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "h1 suspend bob");
            })
        };

        let rot_res = h_rot.await.unwrap();
        h_cls.await.unwrap();
        h_pq2.await.unwrap();
        h_susp.await.unwrap();

        match rot_res {
            Ok(rotated) => {
                assert_eq!(rotated.resource.current_key_version, 2);
                assert_eq!(rotated.resource.wkek_epoch_status, WkekEpochStatus::Active);
            }
            Err(ServerError::Conflict { code, .. }) => {
                assert!(
                    matches!(
                        code,
                        "RECIPIENT_NOT_IN_WORKSPACE"
                            | "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
                            | "ROTATION_ROSTER_INCOMPLETE"
                    ),
                    "unexpected conflict code during H-1 race: {code}"
                );
            }
            Err(other) => panic!("unexpected error during H-1 race: {other:?}"),
        }
    }
}

#[tokio::test]
async fn t5_h2_manifest_create_and_share_atomic_membership_and_active_account_parity() {
    let (identity, policy, vault) = InMemoryIdentityStore::new_linked_triple(64);
    let now = Utc::now();
    let ws = unique_id("ws_h2_mem");
    let ws_id = WorkspaceId::new(&ws).unwrap();
    let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let owner = unique_id("usr_h2_own");
    let member = unique_id("usr_h2_mem");
    let outsider = unique_id("usr_h2_out");

    for u in [&owner, &member, &outsider] {
        identity
            .create_account(make_store_account(u, now))
            .await
            .unwrap();
    }
    policy
        .upsert_role_assignment(make_store_role(
            &ws,
            &owner,
            WorkspaceRole::Owner,
            &owner,
            now,
        ))
        .await
        .unwrap();

    let (dev_own, kp_own) = make_store_pq_device(&owner, &unique_id("dev_h2_own"), now);
    let (dev_mem, kp_mem) = make_store_pq_device(&member, &unique_id("dev_h2_mem"), now);
    let (dev_out, kp_out) = make_store_pq_device(&outsider, &unique_id("dev_h2_out"), now);
    for d in [&dev_own, &dev_mem, &dev_out] {
        vault.register_device_key(d.clone()).await.unwrap();
    }

    let wkek = random_key_32();
    let err_non_member = vault
        .create_resource_with_envelopes(
            make_store_resource(
                &ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("b1"),
                &owner,
                now,
            ),
            vec![
                make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own.device_id.as_str(),
                    kp_own.public_key(),
                    &wkek,
                    1,
                    now,
                ),
                make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &outsider,
                    dev_out.device_id.as_str(),
                    kp_out.public_key(),
                    &wkek,
                    1,
                    now,
                ),
            ],
        )
        .await;
    assert!(matches!(
        err_non_member,
        Err(ServerError::Conflict {
            code: "RECIPIENT_NOT_IN_WORKSPACE",
            ..
        })
    ));

    policy
        .upsert_role_assignment(make_store_role(
            &ws,
            &member,
            WorkspaceRole::Editor,
            &owner,
            now,
        ))
        .await
        .unwrap();
    identity
        .set_account_status(
            &UserId::new(&member).unwrap(),
            AccountStatus::Suspended,
            now,
        )
        .await
        .unwrap();
    let err_suspended_create = vault
        .create_resource_with_envelopes(
            make_store_resource(
                &ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("b2"),
                &owner,
                now,
            ),
            vec![
                make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own.device_id.as_str(),
                    kp_own.public_key(),
                    &wkek,
                    1,
                    now,
                ),
                make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &member,
                    dev_mem.device_id.as_str(),
                    kp_mem.public_key(),
                    &wkek,
                    1,
                    now,
                ),
            ],
        )
        .await;
    assert!(matches!(
        err_suspended_create,
        Err(ServerError::Conflict {
            code: "RECIPIENT_ACCOUNT_INACTIVE",
            ..
        })
    ));

    vault
        .create_resource_with_envelopes(
            make_store_resource(
                &ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("b3"),
                &owner,
                now,
            ),
            vec![make_store_pq_envelope(
                &ws,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &owner,
                dev_own.device_id.as_str(),
                kp_own.public_key(),
                &wkek,
                1,
                now,
            )],
        )
        .await
        .unwrap();

    assert!(matches!(
        vault
            .store_wrapped_envelopes_batch(
                &ws_id,
                &manifest_res,
                vec![make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &member,
                    dev_mem.device_id.as_str(),
                    kp_mem.public_key(),
                    &wkek,
                    1,
                    now,
                )],
                true,
            )
            .await,
        Err(ServerError::Conflict {
            code: "RECIPIENT_ACCOUNT_INACTIVE",
            ..
        })
    ));
    assert!(matches!(
        vault
            .store_wrapped_envelopes_batch(
                &ws_id,
                &manifest_res,
                vec![make_store_pq_envelope(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &outsider,
                    dev_out.device_id.as_str(),
                    kp_out.public_key(),
                    &wkek,
                    1,
                    now,
                )],
                true,
            )
            .await,
        Err(ServerError::Conflict {
            code: "RECIPIENT_NOT_IN_WORKSPACE",
            ..
        })
    ));
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t5_pg_h2_manifest_create_and_share_races_role_revoke_and_suspend() {
    let pool = connect_live_pg_pool(16).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
    let now = Utc::now();

    for round in 0..6usize {
        let ws_create = unique_id(&format!("ws_h2c_r{round}"));
        let ws_share = unique_id(&format!("ws_h2s_r{round}"));
        let owner = unique_id(&format!("usr_h2_own_r{round}"));
        let bob = unique_id(&format!("usr_h2_bob_r{round}"));
        for u in [&owner, &bob] {
            identity
                .create_account(make_store_account(u, now))
                .await
                .unwrap();
        }
        for ws in [&ws_create, &ws_share] {
            policy
                .upsert_role_assignment(make_store_role(
                    ws,
                    &owner,
                    WorkspaceRole::Owner,
                    &owner,
                    now,
                ))
                .await
                .unwrap();
            policy
                .upsert_role_assignment(make_store_role(
                    ws,
                    &bob,
                    WorkspaceRole::Editor,
                    &owner,
                    now,
                ))
                .await
                .unwrap();
        }
        let (dev_own, kp_own) = make_store_pq_device(&owner, &unique_id("dev_h2p_own"), now);
        let (dev_bob, kp_bob) = make_store_pq_device(&bob, &unique_id("dev_h2p_bob"), now);
        kv.register_device_key(dev_own.clone()).await.unwrap();
        kv.register_device_key(dev_bob.clone()).await.unwrap();

        let wkek = random_key_32();
        kv.create_resource_with_envelopes(
            make_store_resource(
                &ws_share,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("blob_h2s"),
                &owner,
                now,
            ),
            vec![make_store_pq_envelope(
                &ws_share,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &owner,
                dev_own.device_id.as_str(),
                kp_own.public_key(),
                &wkek,
                1,
                now,
            )],
        )
        .await
        .unwrap();

        let barrier = Arc::new(Barrier::new(4));
        let h_create = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let rec = make_store_resource(
                &ws_create,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("blob_h2c"),
                &owner,
                now,
            );
            let envs = vec![
                make_store_pq_envelope(
                    &ws_create,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &owner,
                    dev_own.device_id.as_str(),
                    kp_own.public_key(),
                    &wkek,
                    1,
                    now,
                ),
                make_store_pq_envelope(
                    &ws_create,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &bob,
                    dev_bob.device_id.as_str(),
                    kp_bob.public_key(),
                    &wkek,
                    1,
                    now,
                ),
            ];
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.create_resource_with_envelopes(rec, envs).await;
                assert_no_pg_deadlock(&res, "h2 manifest create");
                res
            })
        };
        let h_revoke_create = {
            let b = Arc::clone(&barrier);
            let pol = Arc::clone(&policy);
            let ws_id = WorkspaceId::new(&ws_create).unwrap();
            let own_uid = UserId::new(&owner).unwrap();
            let bob_uid = UserId::new(&bob).unwrap();
            tokio::spawn(async move {
                b.wait().await;
                let res = pol
                    .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                        actor_user_id: own_uid,
                        actor_is_global_admin: true,
                        workspace_id: ws_id,
                        resource_id: None,
                        target_user_id: bob_uid,
                        workspace_only: true,
                        now: now + TimeDelta::seconds(1),
                    })
                    .await;
                assert_no_pg_deadlock(&res, "h2 revoke role on ws_create");
            })
        };
        let h_share = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_id = WorkspaceId::new(&ws_share).unwrap();
            let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
            let env = make_store_pq_envelope(
                &ws_share,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &bob,
                dev_bob.device_id.as_str(),
                kp_bob.public_key(),
                &wkek,
                1,
                now,
            );
            tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .store_wrapped_envelopes_batch(&ws_id, &res_id, vec![env], true)
                    .await;
                assert_no_pg_deadlock(&res, "h2 manifest share");
                res
            })
        };
        let h_suspend = {
            let b = Arc::clone(&barrier);
            let id = Arc::clone(&identity);
            let bob_uid = UserId::new(&bob).unwrap();
            tokio::spawn(async move {
                b.wait().await;
                let res = id
                    .set_account_status(
                        &bob_uid,
                        AccountStatus::Suspended,
                        now + TimeDelta::seconds(1),
                    )
                    .await;
                assert_no_pg_deadlock(&res, "h2 suspend bob");
            })
        };

        let _ = h_create.await.unwrap();
        h_revoke_create.await.unwrap();
        let _ = h_share.await.unwrap();
        h_suspend.await.unwrap();

        let leaked_create: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM wrapped_key_envelopes
             WHERE workspace_id = $1 AND resource_id = $2
               AND recipient_user_id = $3 AND status = 'active'",
        )
        .bind(&ws_create)
        .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
        .bind(&bob)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            leaked_create, 0,
            "H-2 violation: active manifest envelope persisted for revoked member on ws_create"
        );
    }
}

#[tokio::test]
async fn t5_m1_rotate_workspace_wrapped_dek_enforces_request_require_pq_true() {
    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: Some(true),
    })
    .await;
    let admin = srv
        .provision_actor("admin_m1@veil.test", "AdminM1Pass!26", true)
        .await;
    let alice = srv
        .provision_actor("alice_m1@veil.test", "AliceM1Pass!26", false)
        .await;
    let dev_cls = srv.enroll_classical_device(&alice, "dev_m1_cls").await;
    let dev_pq = srv.enroll_pq_device(&alice, "dev_m1_pq").await;

    let ws = "ws_t5_m1_wwd_pq";
    srv.assign_role(&admin, ws, &alice.user_id, "owner").await;
    let wkek_v1 = random_key_32();
    let create_manifest = srv
        .create_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_cls.device_id,
            "blob_m1_v1",
            vec![
                build_classical_envelope_json(
                    &alice.user_id,
                    &dev_cls.device_id,
                    dev_cls.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"m1:cls:1",
                ),
                build_pq_envelope_json(
                    &alice.user_id,
                    &dev_pq.device_id,
                    dev_pq.kp.public_key(),
                    &wkek_v1,
                    EnvelopeScope::Workspace,
                    1,
                    b"m1:pq:1",
                ),
            ],
        )
        .await;
    assert_eq!(create_manifest.status(), StatusCode::CREATED);

    let dek_v1 = random_key_32();
    let doc_res = "res_t5_m1_doc";
    let create_doc = srv
        .create_team_pool_doc(
            &alice,
            ws,
            doc_res,
            &dev_pq.device_id,
            "blob_doc_v1",
            build_team_pool_dek_json(ws, doc_res, &dek_v1, &wkek_v1, 1, 1),
        )
        .await;
    assert_eq!(create_doc.status(), StatusCode::CREATED);

    // M-1: Calling POST /v1/keys/rotate with workspace_wrapped_dek AND require_pq: true MUST
    // reject a classical-tainted WKEK epoch with 400 PQ_HYBRID_KEM_REQUIRED even when server
    // VEIL_REQUIRE_PQ_HYBRID_KEM=false!
    let dek_v2 = random_key_32();
    let wwd_v2 = build_team_pool_dek_json(ws, doc_res, &dek_v2, &wkek_v1, 1, 2);
    let rot_strict = srv
        .client
        .post(format!("{}/v1/keys/rotate", srv.base_url))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": doc_res,
            "new_blob_id": "blob_doc_v2_blocked",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_pq.device_id,
            "workspace_wrapped_dek": wwd_v2,
            "require_pq": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_strict.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        extract_error_code(&rot_strict.json::<Value>().await.unwrap()),
        "PQ_HYBRID_KEM_REQUIRED"
    );

    // Revoke classical device and rotate manifest to pure PQ-hybrid v2 -> team-pool rotate with require_pq: true succeeds!
    assert_eq!(
        srv.revoke_device(&alice, &dev_cls.device_id).await.status(),
        StatusCode::OK
    );
    let wkek_v2 = random_key_32();
    let rot_manifest = srv
        .rotate_manifest(
            &alice,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &dev_pq.device_id,
            "blob_m1_v2",
            2,
            1,
            Some(true),
            vec![build_pq_envelope_json(
                &alice.user_id,
                &dev_pq.device_id,
                dev_pq.kp.public_key(),
                &wkek_v2,
                EnvelopeScope::Workspace,
                2,
                b"m1:pq:2",
            )],
        )
        .await;
    assert_eq!(rot_manifest.status(), StatusCode::OK);

    let wwd_v2_pq = build_team_pool_dek_json(ws, doc_res, &dek_v2, &wkek_v2, 2, 2);
    let rot_strict_ok = srv
        .client
        .post(format!("{}/v1/keys/rotate", srv.base_url))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "workspace_id": ws,
            "resource_id": doc_res,
            "new_blob_id": "blob_doc_v2_ok",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_pq.device_id,
            "workspace_wrapped_dek": wwd_v2_pq,
            "require_pq": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_strict_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn t5_m2_atomic_account_revoke_and_low_polish_wkek_state_validation() {
    let now = Utc::now();
    let ws = WorkspaceId::new("ws_low_polish").unwrap();
    let uid = UserId::new("usr_low_polish").unwrap();
    let non_manifest_stale = OpaqueResourceRecord {
        workspace_id: ws.clone(),
        resource_id: ResourceId::new("res_not_a_manifest").unwrap(),
        current_blob_id: BlobId::new("blob_1").unwrap(),
        current_key_version: 1,
        classification_tags: Vec::new(),
        created_by: uid.clone(),
        created_at: now,
        updated_at: now,
        wkek_epoch_status: WkekEpochStatus::Stale,
        wkek_stale_reason: Some(WKEK_STALE_REASON_DEVICE_REVOKED.to_owned()),
        wkek_stale_since: Some(now),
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
    };
    assert!(matches!(
        veil_server::validate_opaque_resource_wkek_state(&non_manifest_stale),
        Err(ServerError::BadRequest {
            code: "INVALID_WKEK_EPOCH_STATE",
            ..
        })
    ));

    let bad_reason_manifest = OpaqueResourceRecord {
        workspace_id: ws.clone(),
        resource_id: ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        current_blob_id: BlobId::new("blob_2").unwrap(),
        current_key_version: 1,
        classification_tags: Vec::new(),
        created_by: uid,
        created_at: now,
        updated_at: now,
        wkek_epoch_status: WkekEpochStatus::Stale,
        wkek_stale_reason: Some("ARBITRARY_CUSTOM_REASON".to_owned()),
        wkek_stale_since: Some(now),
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
    };
    assert!(matches!(
        veil_server::validate_opaque_resource_wkek_state(&bad_reason_manifest),
        Err(ServerError::BadRequest {
            code: "INVALID_WKEK_EPOCH_STATE",
            ..
        })
    ));

    let srv = StaleWkekTestServer::spawn(ServerOpts {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: Some(true),
    })
    .await;
    let admin = srv
        .provision_actor("admin_m2@veil.test", "AdminM2Pass!26", true)
        .await;
    let missing_resp = srv
        .client
        .post(format!(
            "{}/v1/admin/accounts/usr_does_not_exist/revoke",
            srv.base_url
        ))
        .header("authorization", format!("Bearer {}", admin.access_token))
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
}

fn verify_openapi_local_refs(node: &Value, schemas: &serde_json::Map<String, Value>) {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(ref_str)) = map.get("$ref")
                && let Some(name) = ref_str.strip_prefix("#/components/schemas/")
            {
                assert!(
                    schemas.contains_key(name),
                    "unresolved OpenAPI $ref: {ref_str}"
                );
            }
            for val in map.values() {
                verify_openapi_local_refs(val, schemas);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                verify_openapi_local_refs(item, schemas);
            }
        }
        _ => {}
    }
}
