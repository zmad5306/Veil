//! Opaque-box 4-tier E2E test suite for ADR-005 Story 3 (GitHub Issue #184) — Part 3:
//! - Migration `0012_signed_rosters_and_workspace_authority.sql` standalone idempotency,
//!   Phase-2 `ML-DSA-65` `CHECK` constraints, `ON DELETE RESTRICT`/`CASCADE` FK semantics,
//!   and equivocation `UNIQUE` guards (F6)
//! - `PostgreSQL` 16 vs `InMemory` store parity, Global Lock Hierarchy (L1–L5) & `InMemory`
//!   Lock DAG (`Policy -> KeyVault -> Identity`), 16-attempt TOCTOU fixed-point convergence,
//!   and flagship 24-task × 30-round `40P01` concurrency deadlock stress (F7).
//!
//! Non-ignored tests (3) run on every `cargo test`; live `PostgreSQL` 16 tests (21) are
//! marked `#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]`.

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
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use veil_core::crypto::{
    CipherSuite, ClientKeyPair, DeviceRosterEntry, DeviceRosterStatement, Ed25519Signature,
    Ed25519SigningKey, EnvelopeScope, HybridClientKeyPair, KeyWrapAlgorithm, MemoryLockPolicy,
    RosterDeviceStatus, RosterKemAlgorithm, SecretBuffer, SigningAlgorithm,
    UnsignedDeviceRosterStatement, UnsignedWkekEpochCommitment,
    UnsignedWorkspaceAuthorityStatement, WkekEpochCommitment, WkekRecipientDevice, WkekWrapPosture,
    WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceAuthorityStatement, WrapOptions,
    X25519PublicKey, compute_recipient_devices_hash, compute_wkek_key_commitment,
    encode_device_roster_transcript, encode_wkek_epoch_commitment_transcript,
    encode_workspace_authority_transcript, hash_device_roster_statement,
    hash_wkek_epoch_commitment, hash_workspace_authority_statement, sha256_digest,
    sign_device_roster_statement, sign_wkek_epoch_commitment, sign_workspace_authority_statement,
    wrap_key_hybrid_with_options, wrap_key_with_options,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519, DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
    build_device_self_pop_transcript, build_http_dpop_transcript, canonicalize_dpop_path_and_query,
};
use veil_core::storage::BlobId;
use veil_core::{DeviceId, ResourceId, UserId, WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId};

use veil_server::auth::{AccountRole, AccountStatus, hash_password_argon2id};
use veil_server::capability::ExchangeSessionManager;
use veil_server::config::{Argon2Config, DEFAULT_MAX_DEVICES_PER_USER, ServerConfig};
use veil_server::dpop::{DEVICE_ID_HEADER, DPOP_HEADER, InMemoryDpopNonceStore};
use veil_server::error::ServerError;
use veil_server::http::{AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router};
use veil_server::keys::{
    DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture,
    HardwareIsolationPosture, OpaqueResourceRecord, WkekEpochStatus, WrappedEnvelopeStatus,
    WrappedKeyEnvelopeRecord,
};
use veil_server::policy::{WorkspaceRole, WorkspaceRoleAssignment};
use veil_server::signed_rosters::{
    AppendDeviceRosterRequest, AppendWorkspaceAuthorityRequest, RegisterAccountRootRequest,
    ResetAccountRootRequest, WkekCommitmentSubmission,
};
use veil_server::store::{
    AccountRecord, Clock, IdentityStore, InMemoryAuditStore, InMemoryIdentityStore, KeyVaultStore,
    PasswordRotation, PolicyStore, PostgresIdentityStore, PostgresKeyVaultStore,
    PostgresPolicyStore, SessionCreationLimits, SessionRecord, TestClock,
};

const BOOTSTRAP_TOKEN: &str = "bootstrap-story184-e2e-pg-concurrency-0123456789abcdef";
const MIGRATION_0012_SQL: &str =
    include_str!("../migrations/0012_signed_rosters_and_workspace_authority.sql");

// ---------------------------------------------------------------------------
// Isolation, Deadlock & Live-PG Helpers
// ---------------------------------------------------------------------------

fn unique_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

fn assert_no_pg_deadlock<T>(res: &Result<T, ServerError>, context: &str) {
    if let Err(err) = res {
        let msg = err.to_string();
        assert!(
            !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
            "PostgreSQL 40P01 deadlock detected in {context}: {msg}"
        );
        assert!(
            !matches!(err, ServerError::Internal(_)),
            "unexpected ServerError::Internal in {context}: {msg}"
        );
    }
}

fn assert_no_http_deadlock(status: u16, body: &Value, context: &str) {
    let serialized = body.to_string();
    assert_ne!(
        status, 500,
        "HTTP 500 internal error in {context}: {serialized}"
    );
    assert!(
        !serialized.contains("40P01") && !serialized.to_ascii_lowercase().contains("deadlock"),
        "HTTP deadlock error in {context}: {serialized}"
    );
}

fn assert_pg_sqlstate(err: &sqlx::Error, expected_code: &str, context: &str) {
    let db_err = err
        .as_database_error()
        .unwrap_or_else(|| panic!("expected PgDatabaseError in {context}, got: {err}"));
    assert_eq!(
        db_err.code().as_deref(),
        Some(expected_code),
        "unexpected SQLSTATE in {context}: code={:?}, constraint={:?}, msg={}",
        db_err.code(),
        db_err.constraint(),
        db_err.message()
    );
}

async fn connect_live_pg_pool(max_connections: u32) -> PgPool {
    let db_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .expect("VEIL_TEST_DATABASE_URL must be set for live PostgreSQL tests");
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(&db_url)
        .await
        .expect("connect to live PostgreSQL");
    let id_store = PostgresIdentityStore::new(pool.clone());
    id_store.migrate().await.expect("run embedded migrations");
    pool
}

fn gen_ed25519() -> Ed25519SigningKey {
    Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).expect("gen ed25519")
}

fn gen_secret_32() -> SecretBuffer {
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    raw[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    SecretBuffer::with_policy(raw, MemoryLockPolicy::NoLock).expect("gen secret 32")
}

// ---------------------------------------------------------------------------
// Direct Store Helpers (InMemory & Postgres Concurrency / Parity)
// ---------------------------------------------------------------------------

fn make_store_account(user_id: &str, username: &str, now: DateTime<Utc>) -> AccountRecord {
    AccountRecord {
        user_id: UserId::new(user_id).unwrap(),
        username: username.to_owned(),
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
    let sid = Uuid::new_v4();
    SessionRecord {
        session_id: sid,
        user_id: UserId::new(user_id).unwrap(),
        device_id: device_id.map(|d| DeviceId::new(d).unwrap()),
        access_token_hash: sha256_digest(format!("acc_{sid}").as_bytes()),
        refresh_token_hash: sha256_digest(format!("ref_{sid}").as_bytes()),
        access_expires_at: now + TimeDelta::hours(1),
        refresh_expires_at: now + TimeDelta::days(7),
        revoked_at: None,
        created_at: now,
        last_refreshed_at: None,
    }
}

struct StressDevice {
    record: DevicePublicKeyRecord,
    kem: HybridClientKeyPair,
    dsk: Ed25519SigningKey,
}

impl StressDevice {
    fn generate(
        user_id: &str,
        device_id: &str,
        status: DeviceKeyStatus,
        now: DateTime<Utc>,
    ) -> Self {
        let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let dsk = gen_ed25519();
        let dpk = *dsk.verifying_key().unwrap().as_bytes();
        let record = DevicePublicKeyRecord {
            device_id: DeviceId::new(device_id).unwrap(),
            user_id: UserId::new(user_id).unwrap(),
            public_key_x25519: *kem.public_key().x25519.as_bytes(),
            public_key_mlkem768: Some(kem.public_key().ml_kem_768.as_bytes().to_vec()),
            public_key_ed25519: Some(dpk),
            algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status,
            enrolled_at: now,
            revoked_at: None,
        };
        Self { record, kem, dsk }
    }

    fn roster_entry(
        &self,
        status: RosterDeviceStatus,
        revoked_at: Option<i64>,
    ) -> DeviceRosterEntry {
        DeviceRosterEntry {
            device_id: self.record.device_id.as_str().to_owned(),
            status,
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: self.record.public_key_x25519,
            public_key_mlkem: self.record.public_key_mlkem768.clone().unwrap_or_default(),
            device_signing_pk: self.record.public_key_ed25519.unwrap(),
            enrolled_at: self.record.enrolled_at.timestamp(),
            revoked_at,
        }
    }

    fn wkek_recipient(&self) -> WkekRecipientDevice {
        WkekRecipientDevice {
            user_id: self.record.user_id.as_str().to_owned(),
            device_id: self.record.device_id.as_str().to_owned(),
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: self.record.public_key_x25519,
            public_key_mlkem768: self.record.public_key_mlkem768.clone().unwrap_or_default(),
            device_signing_pk: self.dsk.verifying_key().unwrap(),
        }
    }

    fn wrap_envelope(
        &self,
        secret: &SecretBuffer,
        workspace_id: &str,
        resource_id: &str,
        key_version: u32,
        now: DateTime<Utc>,
    ) -> WrappedKeyEnvelopeRecord {
        let aad = format!("{workspace_id}:{resource_id}:v{key_version}").into_bytes();
        let wrapped = wrap_key_hybrid_with_options(
            secret,
            self.kem.public_key(),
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
        let eph: [u8; 32] = wrapped.ephemeral_public_key.try_into().unwrap();
        let nonce: [u8; 12] = wrapped.nonce.try_into().unwrap();
        let integrity_tag: [u8; 16] = tag.try_into().unwrap();
        WrappedKeyEnvelopeRecord {
            envelope_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(workspace_id).unwrap(),
            resource_id: ResourceId::new(resource_id).unwrap(),
            recipient_user_id: self.record.user_id.clone(),
            recipient_device_id: self.record.device_id.clone(),
            key_version,
            wrap_algorithm: wrapped.algorithm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            ephemeral_public_key: eph,
            kem_ciphertext: wrapped.kem_ciphertext,
            nonce,
            wrapped_key_ciphertext: ct.to_vec(),
            integrity_tag,
            aad_context: aad,
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        }
    }
}

fn make_store_resource(
    workspace_id: &str,
    resource_id: &str,
    blob_id: &str,
    created_by: &str,
    now: DateTime<Utc>,
) -> OpaqueResourceRecord {
    OpaqueResourceRecord {
        workspace_id: WorkspaceId::new(workspace_id).unwrap(),
        resource_id: ResourceId::new(resource_id).unwrap(),
        current_blob_id: BlobId::new(blob_id).unwrap(),
        current_key_version: 1,
        classification_tags: Vec::new(),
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
fn make_store_commitment_submission(
    wkek: &SecretBuffer,
    ws: &str,
    wk_version: u32,
    prev_commitment_hash: [u8; 32],
    authority_seq: u64,
    authority_hash: [u8; 32],
    recipients: &[&StressDevice],
    signer: &StressDevice,
    signer_root_generation: u64,
    signer_roster_seq: u64,
    now: DateTime<Utc>,
) -> WkekCommitmentSubmission {
    let mut recs: Vec<WkekRecipientDevice> =
        recipients.iter().map(|d| d.wkek_recipient()).collect();
    recs.sort_by(|a, b| {
        a.user_id
            .as_bytes()
            .cmp(b.user_id.as_bytes())
            .then_with(|| a.device_id.as_bytes().cmp(b.device_id.as_bytes()))
    });
    let rec_hash = compute_recipient_devices_hash(&recs).unwrap();
    let key_comm = compute_wkek_key_commitment(
        wkek,
        ws,
        wk_version,
        &prev_commitment_hash,
        authority_seq,
        &authority_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();
    let commitment = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: ws.to_owned(),
            wk_version,
            prev_commitment_hash,
            authority_seq,
            authority_statement_hash: authority_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: key_comm,
            issued_at: now.timestamp(),
            signer_user_id: signer.record.user_id.as_str().to_owned(),
            signer_root_generation,
            signer_roster_seq,
            signer_device_id: Some(signer.record.device_id.as_str().to_owned()),
        },
        &signer.dsk,
    )
    .unwrap();
    let canonical_payload = encode_wkek_epoch_commitment_transcript(&commitment).unwrap();
    let commitment_hash = hash_wkek_epoch_commitment(&commitment).unwrap();
    WkekCommitmentSubmission {
        caller_user_id: signer.record.user_id.clone(),
        caller_device_id: Some(signer.record.device_id.clone()),
        commitment,
        canonical_payload,
        commitment_hash,
        require_strict_pq: true,
        now,
    }
}

fn make_register_root_req(
    user_id: &str,
    rsk: &Ed25519SigningKey,
    devices: &[&StressDevice],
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
        root_signing_pk_ed25519: *rsk.verifying_key().unwrap().as_bytes(),
        pq_signing_pk: None,
        genesis_statement: stmt,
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
            member_root_pk: rsk.verifying_key().unwrap().as_bytes().to_vec(),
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

// ---------------------------------------------------------------------------
// HTTP Server Harness (Dual InMemory & Live Postgres Parity)
// ---------------------------------------------------------------------------

struct DualBackendServer {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    pg_identity: Option<Arc<PostgresIdentityStore>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for DualBackendServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn build_server_config(require_signed_rosters: bool, require_device_pop: bool) -> ServerConfig {
    let env: HashMap<String, String> = HashMap::from([
        (
            "VEIL_DATABASE_URL".to_owned(),
            "postgres://localhost/veil_test".to_owned(),
        ),
        ("VEIL_JWT_SIGNING_KEY_HEX".to_owned(), "11".repeat(32)),
        (
            "VEIL_CAPABILITY_SIGNING_KEY_HEX".to_owned(),
            "22".repeat(32),
        ),
        ("VEIL_TOTP_ENCRYPTION_KEY".to_owned(), "33".repeat(32)),
        ("VEIL_TLS_TERMINATED_BY_PROXY".to_owned(), "true".to_owned()),
        (
            "VEIL_ADMIN_BOOTSTRAP_TOKEN".to_owned(),
            BOOTSTRAP_TOKEN.to_owned(),
        ),
        (
            "VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(),
            require_signed_rosters.to_string(),
        ),
        (
            "VEIL_REQUIRE_DEVICE_POP".to_owned(),
            require_device_pop.to_string(),
        ),
        ("VEIL_REQUIRE_PQ_HYBRID_KEM".to_owned(), "false".to_owned()),
        (
            "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION".to_owned(),
            "true".to_owned(),
        ),
    ]);
    let mut cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
    cfg.argon2 = Argon2Config::fast_for_tests();
    cfg.auth_rate_limit_max_requests = 10_000;
    cfg
}

impl DualBackendServer {
    async fn spawn_in_memory(require_signed_rosters: bool, require_device_pop: bool) -> Self {
        let cfg = Arc::new(build_server_config(
            require_signed_rosters,
            require_device_pop,
        ));
        let clock = Arc::new(TestClock::new(
            DateTime::from_timestamp(1_770_000_000, 0).unwrap(),
        ));
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let (identity, policy, key_vault) =
            InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
        let state = AppState::with_all_stores_and_dpop(
            cfg,
            Arc::new(identity),
            Arc::new(policy),
            Arc::new(key_vault),
            Arc::new(InMemoryAuditStore::new()),
            Arc::new(ExchangeSessionManager::new()),
            Arc::new(InMemoryDpopNonceStore::new()),
            clock_dyn,
        )
        .unwrap();
        Self::spawn_state(state, clock, None).await
    }

    async fn spawn_postgres(
        pool: PgPool,
        require_signed_rosters: bool,
        require_device_pop: bool,
    ) -> Self {
        let cfg = Arc::new(build_server_config(
            require_signed_rosters,
            require_device_pop,
        ));
        let clock = Arc::new(TestClock::new(
            DateTime::from_timestamp(1_770_000_000, 0).unwrap(),
        ));
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let pg_identity = Arc::new(PostgresIdentityStore::new(pool));
        pg_identity.migrate().await.unwrap();
        let state = AppState::with_postgres(cfg, pg_identity.clone(), clock_dyn).unwrap();
        Self::spawn_state(state, clock, Some(pg_identity)).await
    }

    async fn spawn_state(
        state: AppState,
        clock: Arc<TestClock>,
        pg_identity: Option<Arc<PostgresIdentityStore>>,
    ) -> Self {
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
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
            pg_identity,
            handle,
        }
    }
}

struct HttpActor {
    username: String,
    password: String,
    user_id: String,
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

enum HttpDeviceKem {
    Classical(ClientKeyPair),
    Hybrid(Box<HybridClientKeyPair>),
}

struct HttpDevice {
    device_id: String,
    user_id: String,
    algorithm: RosterKemAlgorithm,
    kem: HttpDeviceKem,
    dsk: Ed25519SigningKey,
    enrolled_at: i64,
    status: String,
}

impl HttpDevice {
    fn x25519_pk(&self) -> [u8; 32] {
        match &self.kem {
            HttpDeviceKem::Classical(kp) => *kp.public_key().as_bytes(),
            HttpDeviceKem::Hybrid(kp) => *kp.public_key().x25519.as_bytes(),
        }
    }

    fn mlkem_pk(&self) -> Vec<u8> {
        match &self.kem {
            HttpDeviceKem::Classical(_) => Vec::new(),
            HttpDeviceKem::Hybrid(kp) => kp.public_key().ml_kem_768.as_bytes().to_vec(),
        }
    }

    fn to_roster_entry(
        &self,
        status: RosterDeviceStatus,
        revoked_at: Option<i64>,
    ) -> DeviceRosterEntry {
        DeviceRosterEntry {
            device_id: self.device_id.clone(),
            status,
            kem_algorithm: self.algorithm,
            public_key_x25519: self.x25519_pk(),
            public_key_mlkem: self.mlkem_pk(),
            device_signing_pk: *self.dsk.verifying_key().unwrap().as_bytes(),
            enrolled_at: self.enrolled_at,
            revoked_at,
        }
    }

    fn to_wkek_recipient(&self) -> WkekRecipientDevice {
        WkekRecipientDevice {
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            kem_algorithm: self.algorithm,
            public_key_x25519: self.x25519_pk(),
            public_key_mlkem768: self.mlkem_pk(),
            device_signing_pk: self.dsk.verifying_key().unwrap(),
        }
    }
}

fn generate_totp_code(secret_b32: &str, now_secs: u64) -> String {
    let bytes = Secret::Encoded(secret_b32.to_owned()).to_bytes().unwrap();
    let totp = TOTP::new_unchecked(
        Algorithm::SHA1,
        6,
        1,
        30,
        bytes,
        Some("Veil".to_owned()),
        "user@veil.test".to_owned(),
    );
    totp.generate(now_secs)
}

async fn login_and_enroll_totp(
    server: &DualBackendServer,
    username: &str,
    password: &str,
) -> HttpActor {
    let login = server
        .client
        .post(format!("{}/v1/auth/login", server.base_url))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status().as_u16(), 200);
    let lj: Value = login.json().await.unwrap();
    let user_id = lj["user_id"].as_str().unwrap().to_owned();
    let access_token = lj["access_token"].as_str().unwrap().to_owned();

    let enroll = server
        .client
        .post(format!("{}/v1/auth/totp/enroll", server.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "current_password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll.status().as_u16(), 200);
    let ej: Value = enroll.json().await.unwrap();
    let totp_secret = ej["secret_base32"].as_str().unwrap().to_owned();
    let code = generate_totp_code(
        &totp_secret,
        u64::try_from(server.clock.now().timestamp()).unwrap(),
    );
    let confirm = server
        .client
        .post(format!("{}/v1/auth/totp/confirm", server.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm.status().as_u16(), 200);
    let cj: Value = confirm.json().await.unwrap();
    HttpActor {
        username: username.to_owned(),
        password: password.to_owned(),
        user_id,
        access_token,
        step_up_token: cj["step_up_token"].as_str().unwrap().to_owned(),
        totp_secret,
    }
}

async fn provision_http_user(server: &DualBackendServer, prefix: &str) -> HttpActor {
    let username = format!("{}@veil.test", unique_id(prefix));
    let password = "User!Pass18499";
    let resp = server
        .client
        .post(format!("{}/v1/auth/register", server.base_url))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    login_and_enroll_totp(server, &username, password).await
}

/// Provisions a unique isolated Admin account safe for repeatable shared `veil_test` DB runs.
async fn provision_isolated_admin(server: &DualBackendServer, prefix: &str) -> HttpActor {
    let username = format!("{}@veil.test", unique_id(prefix));
    let password = "Admin!Pass18499";
    if let Some(ref pg_id) = server.pg_identity {
        let now = server.clock.now();
        let hash = hash_password_argon2id(password, Argon2Config::fast_for_tests()).unwrap();
        let rec = AccountRecord {
            user_id: UserId::new(unique_id("adm")).unwrap(),
            username: username.clone(),
            password_hash: hash,
            role: AccountRole::Admin,
            status: AccountStatus::Active,
            credentials_version: 1,
            created_at: now,
            updated_at: now,
            status_changed_at: None,
        };
        pg_id.create_account(rec).await.unwrap();
    } else {
        let resp = server
            .client
            .post(format!("{}/v1/admin/bootstrap", server.base_url))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_TOKEN)
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);
    }
    login_and_enroll_totp(server, &username, password).await
}

async fn login_fresh_http_session(server: &DualBackendServer, actor: &HttpActor) -> HttpActor {
    server.clock.advance_secs(35);
    let login = server
        .client
        .post(format!("{}/v1/auth/login", server.base_url))
        .json(&json!({ "username": actor.username, "password": actor.password }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status().as_u16(), 200);
    let lj: Value = login.json().await.unwrap();
    let access_token = lj["access_token"].as_str().unwrap().to_owned();
    let code = generate_totp_code(
        &actor.totp_secret,
        u64::try_from(server.clock.now().timestamp()).unwrap(),
    );
    let verify = server
        .client
        .post(format!("{}/v1/auth/totp/verify", server.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify.status().as_u16(), 200);
    let vj: Value = verify.json().await.unwrap();
    HttpActor {
        username: actor.username.clone(),
        password: actor.password.clone(),
        user_id: actor.user_id.clone(),
        access_token,
        step_up_token: vj["step_up_token"].as_str().unwrap().to_owned(),
        totp_secret: actor.totp_secret.clone(),
    }
}

async fn enroll_http_device(
    server: &DualBackendServer,
    actor: &HttpActor,
    device_id: &str,
    hybrid_pq: bool,
) -> HttpDevice {
    let kem = if hybrid_pq {
        HttpDeviceKem::Hybrid(Box::new(
            HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        ))
    } else {
        HttpDeviceKem::Classical(ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap())
    };
    let dsk = gen_ed25519();
    let ts = server.clock.now().timestamp();
    let nonce: [u8; 16] = *Uuid::new_v4().as_bytes();
    let (alg_str, kem_alg_id, x_bytes, ml_bytes) = match &kem {
        HttpDeviceKem::Hybrid(kp) => (
            "x25519-mlkem768",
            DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
            *kp.public_key().x25519.as_bytes(),
            kp.public_key().ml_kem_768.as_bytes().to_vec(),
        ),
        HttpDeviceKem::Classical(kp) => (
            "x25519",
            DEVICE_SELF_POP_KEM_ALG_X25519,
            *kp.public_key().as_bytes(),
            Vec::new(),
        ),
    };
    let dpk = *dsk.verifying_key().unwrap().as_bytes();
    let transcript = build_device_self_pop_transcript(
        &actor.user_id,
        device_id,
        kem_alg_id,
        &x_bytes,
        &ml_bytes,
        &dpk,
        &sha256_digest(actor.access_token.as_bytes()),
        &sha256_digest(actor.step_up_token.as_bytes()),
        ts,
        &nonce,
    );
    let sig = dsk.sign(&transcript).unwrap();
    let mut payload = json!({
        "device_id": device_id,
        "public_key_b64": BASE64_STANDARD.encode(x_bytes),
        "algorithm": alg_str,
        "public_key_ed25519_b64": BASE64_STANDARD.encode(dpk),
        "device_self_pop_ts_unix_secs": ts,
        "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
        "device_self_pop_sig_b64": BASE64_STANDARD.encode(sig.as_bytes()),
    });
    if !ml_bytes.is_empty() {
        payload.as_object_mut().unwrap().insert(
            "public_key_mlkem768_b64".to_owned(),
            Value::String(BASE64_STANDARD.encode(&ml_bytes)),
        );
    }
    let resp = server
        .client
        .post(format!("{}/v1/devices/enroll", server.base_url))
        .header("authorization", format!("Bearer {}", actor.access_token))
        .header(STEP_UP_HEADER, &actor.step_up_token)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();
    let enrolled_at: DateTime<Utc> = body["enrolled_at"].as_str().unwrap().parse().unwrap();
    HttpDevice {
        device_id: device_id.to_owned(),
        user_id: actor.user_id.clone(),
        algorithm: if hybrid_pq {
            RosterKemAlgorithm::X25519MlKem768
        } else {
            RosterKemAlgorithm::X25519
        },
        kem,
        dsk,
        enrolled_at: enrolled_at.timestamp(),
        status: body["status"].as_str().unwrap().to_owned(),
    }
}

async fn send_http_dpop(
    server: &DualBackendServer,
    method: Method,
    path_and_query: &str,
    actor: &HttpActor,
    device: Option<&HttpDevice>,
    body: Option<&Value>,
) -> (u16, Value) {
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v).unwrap(),
        None => Vec::new(),
    };
    let url = format!("{}{}", server.base_url, path_and_query);
    let mut req = server
        .client
        .request(method.clone(), &url)
        .header("authorization", format!("Bearer {}", actor.access_token))
        .header(STEP_UP_HEADER, &actor.step_up_token);
    if let Some(dev) = device {
        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let canonical = canonicalize_dpop_path_and_query(path, query).unwrap();
        let ts_ascii = server.clock.now().timestamp().to_string();
        let nonce_b64url = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes());
        let transcript = build_http_dpop_transcript(
            method.as_str(),
            &canonical,
            &dev.device_id,
            &ts_ascii,
            &nonce_b64url,
            actor.access_token.as_bytes(),
            actor.step_up_token.as_bytes(),
            &body_bytes,
        );
        let sig = dev.dsk.sign(&transcript).unwrap();
        req = req.header(DEVICE_ID_HEADER, &dev.device_id).header(
            DPOP_HEADER,
            format!(
                "v1.{ts_ascii}.{nonce_b64url}.{}",
                URL_SAFE_NO_PAD.encode(sig.as_bytes())
            ),
        );
    }
    if body.is_some() {
        req = req
            .header("content-type", "application/json")
            .body(body_bytes);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    (status, val)
}

fn http_roster_to_json(stmt: &DeviceRosterStatement) -> Value {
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

fn http_authority_to_json(stmt: &WorkspaceAuthorityStatement) -> Value {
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

fn http_commitment_to_json(c: &WkekEpochCommitment) -> Value {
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

fn build_http_envelope_json(
    wkek: &SecretBuffer,
    dev: &HttpDevice,
    ws: &str,
    res: &str,
    key_version: u32,
    classical: bool,
) -> Value {
    let aad = format!("{ws}:{res}:v{key_version}");
    if !classical && let HttpDeviceKem::Hybrid(ref kp) = dev.kem {
        let w = wrap_key_hybrid_with_options(
            wkek,
            kp.public_key(),
            WrapOptions {
                algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
                scope: EnvelopeScope::Workspace,
                key_version,
                aad: aad.as_bytes(),
                lock_policy: Some(MemoryLockPolicy::NoLock),
            },
        )
        .unwrap();
        let (ct, tag) = w
            .wrapped_key_ciphertext
            .split_at(w.wrapped_key_ciphertext.len() - 16);
        json!({
            "recipient_user_id": dev.user_id,
            "recipient_device_id": dev.device_id,
            "key_version": key_version,
            "wrap_algorithm": w.algorithm.as_str(),
            "payload_cipher_suite": "aes-256-gcm",
            "ephemeral_public_key_b64": BASE64_STANDARD.encode(w.ephemeral_public_key),
            "kem_ciphertext_b64": BASE64_STANDARD.encode(w.kem_ciphertext.as_ref().unwrap()),
            "nonce_b64": BASE64_STANDARD.encode(w.nonce),
            "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
            "integrity_tag_b64": BASE64_STANDARD.encode(tag),
            "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
        })
    } else {
        let pk = X25519PublicKey::from_bytes(dev.x25519_pk());
        let w = wrap_key_with_options(
            wkek,
            &pk,
            WrapOptions {
                algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
                scope: EnvelopeScope::Workspace,
                key_version,
                aad: aad.as_bytes(),
                lock_policy: Some(MemoryLockPolicy::NoLock),
            },
        )
        .unwrap();
        let (ct, tag) = w
            .wrapped_key_ciphertext
            .split_at(w.wrapped_key_ciphertext.len() - 16);
        json!({
            "recipient_user_id": dev.user_id,
            "recipient_device_id": dev.device_id,
            "key_version": key_version,
            "wrap_algorithm": w.algorithm.as_str(),
            "payload_cipher_suite": "aes-256-gcm",
            "ephemeral_public_key_b64": BASE64_STANDARD.encode(w.ephemeral_public_key),
            "nonce_b64": BASE64_STANDARD.encode(w.nonce),
            "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
            "integrity_tag_b64": BASE64_STANDARD.encode(tag),
            "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn build_http_commitment(
    wkek: &SecretBuffer,
    ws: &str,
    wk_version: u32,
    prev_hash: [u8; 32],
    authority_seq: u64,
    authority_hash: [u8; 32],
    posture: WkekWrapPosture,
    recipients: &[&HttpDevice],
    signer_uid: &str,
    signer_gen: u64,
    signer_roster_seq: u64,
    signer_dev_id: Option<&str>,
    signer_key: &Ed25519SigningKey,
    issued_at: i64,
) -> WkekEpochCommitment {
    let mut recs: Vec<WkekRecipientDevice> =
        recipients.iter().map(|d| d.to_wkek_recipient()).collect();
    recs.sort_by(|a, b| {
        a.user_id
            .as_bytes()
            .cmp(b.user_id.as_bytes())
            .then_with(|| a.device_id.as_bytes().cmp(b.device_id.as_bytes()))
    });
    let rec_hash = compute_recipient_devices_hash(&recs).unwrap();
    let kc = compute_wkek_key_commitment(
        wkek,
        ws,
        wk_version,
        &prev_hash,
        authority_seq,
        &authority_hash,
        posture,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();
    sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: ws.to_owned(),
            wk_version,
            prev_commitment_hash: prev_hash,
            authority_seq,
            authority_statement_hash: authority_hash,
            wrap_posture: posture,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: kc,
            issued_at,
            signer_user_id: signer_uid.to_owned(),
            signer_root_generation: signer_gen,
            signer_roster_seq,
            signer_device_id: signer_dev_id.map(str::to_owned),
        },
        signer_key,
    )
    .unwrap()
}

/// Shared Pillar 1 & 2 lifecycle executed identically on `InMemory` (`t1_f7_in_memory`) and live PG (`t1_f7_pg`).
async fn run_full_pillar1_and_pillar2_lifecycle(
    server: &DualBackendServer,
) -> (String, String, String) {
    let admin = provision_isolated_admin(server, "adm_life").await;
    let alice = provision_http_user(server, "alice_life").await;
    let bob = provision_http_user(server, "bob_life").await;

    let dev_adm = enroll_http_device(server, &admin, &unique_id("dev_adm"), true).await;
    let dev_a1 = enroll_http_device(server, &alice, &unique_id("dev_a1"), true).await;
    let dev_b1 = enroll_http_device(server, &bob, &unique_id("dev_b1"), true).await;
    assert_eq!(dev_a1.status, "active");

    let rsk_a1 = gen_ed25519();
    let rsk_b = gen_ed25519();

    // 1. Register roots.
    let sa1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a1.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a1,
    )
    .unwrap();
    let ha1 = hash_device_roster_statement(&sa1).unwrap();
    let (st, resp) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_a1.verifying_key().unwrap().as_bytes()),
            "genesis_statement": http_roster_to_json(&sa1),
        })),
    )
    .await;
    assert_eq!(st, 201, "root init failed: {resp}");

    let sb1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_b1.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_b,
    )
    .unwrap();
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/root",
        &bob,
        Some(&dev_b1),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_b.verifying_key().unwrap().as_bytes()),
            "genesis_statement": http_roster_to_json(&sb1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // 2. Enroll pending dev_a2 and approve via roster seq=2.
    let alice_s2 = login_fresh_http_session(server, &alice).await;
    let dev_a2 = enroll_http_device(server, &alice_s2, &unique_id("dev_a2"), true).await;
    assert_eq!(dev_a2.status, "pending_approval");
    let mut entries2 = vec![
        dev_a1.to_roster_entry(RosterDeviceStatus::Active, None),
        dev_a2.to_roster_entry(RosterDeviceStatus::Active, None),
    ];
    entries2.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let sa2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: ha1,
            issued_at: server.clock.now().timestamp(),
            entries: entries2,
        },
        &rsk_a1,
    )
    .unwrap();
    let (st, r2) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a1),
        Some(&http_roster_to_json(&sa2)),
    )
    .await;
    assert_eq!(st, 201, "approve dev_a2 failed: {r2}");
    assert_eq!(r2["activated_device_ids"], json!([dev_a2.device_id]));

    // 3. Authority genesis + legacy role lockout.
    let ws = unique_id("ws_life");
    let auth0 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a1,
    )
    .unwrap();
    let ah0 = hash_workspace_authority_statement(&auth0).unwrap();
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&http_authority_to_json(&auth0)),
    )
    .await;
    assert_eq!(st, 201);

    let mut members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: ah0,
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members,
        },
        &rsk_a1,
    )
    .unwrap();
    let ah1 = hash_workspace_authority_statement(&auth1).unwrap();
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&http_authority_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201);

    let (st_lock, r_lock) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": bob.user_id, "role": "viewer" })),
    )
    .await;
    assert_eq!(st_lock, 409);
    assert_eq!(r_lock["error"]["code"], "SIGNED_AUTHORITY_REQUIRED");

    // 4. Manifest create v1 with inline commitment + rotate v1->v2 with chained commitment.
    let wkek1 = gen_secret_32();
    let comm1 = build_http_commitment(
        &wkek1,
        &ws,
        1,
        [0u8; 32],
        2,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1, &dev_a2, &dev_b1],
        &alice.user_id,
        1,
        2,
        Some(&dev_a1.device_id),
        &dev_a1.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "current_blob_id": unique_id("blob_v1"),
            "key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [
                build_http_envelope_json(&wkek1, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_http_envelope_json(&wkek1, &dev_a2, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_http_envelope_json(&wkek1, &dev_b1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": http_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let wkek2 = gen_secret_32();
    let comm2 = build_http_commitment(
        &wkek2,
        &ws,
        2,
        ch1,
        2,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1, &dev_a2, &dev_b1],
        &alice.user_id,
        1,
        2,
        Some(&dev_a1.device_id),
        &dev_a1.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": unique_id("blob_v2"),
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [
                build_http_envelope_json(&wkek2, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_http_envelope_json(&wkek2, &dev_a2, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_http_envelope_json(&wkek2, &dev_b1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
            ],
            "wkek_commitment": http_commitment_to_json(&comm2),
        })),
    )
    .await;
    assert_eq!(st, 200);

    // 5. Admin break-glass root/reset Alice -> gen=2, ws marked stale, historical gen=1 preserved, gen=2 condition (a) activation.
    let rsk_a2 = gen_ed25519();
    let (st, rst) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&dev_adm),
        Some(&json!({
            "user_id": alice.user_id,
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_a2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200, "reset failed: {rst}");
    assert_eq!(rst["root_identity"]["root_generation"], 2);
    assert_eq!(rst["affected_stale_workspace_ids"], json!([ws]));

    // Bob reads Alice's historical gen=1 chain (2 statements).
    let hist_resp = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/{}/roster",
            server.base_url, alice.user_id
        ))
        .header("authorization", format!("Bearer {}", bob.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(hist_resp.status().as_u16(), 200);
    let hist: Value = hist_resp.json().await.unwrap();
    assert_eq!(hist["statements"].as_array().unwrap().len(), 2);

    // Alice enrolls gen-2 device and activates via condition (a).
    let alice_g2 = login_fresh_http_session(server, &alice).await;
    let dev_a_g2 = enroll_http_device(server, &alice_g2, &unique_id("dev_ag2"), true).await;
    assert_eq!(dev_a_g2.status, "pending_approval");
    let sa_g2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a_g2.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a2,
    )
    .unwrap();
    let (st, g2_resp) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/roster",
        &alice_g2,
        Some(&dev_a_g2),
        Some(&http_roster_to_json(&sa_g2)),
    )
    .await;
    assert_eq!(st, 201, "gen2 condition (a) failed: {g2_resp}");
    assert_eq!(g2_resp["session_bound_device_id"], dev_a_g2.device_id);

    (ws, alice.user_id, dev_a_g2.device_id)
}

// ===========================================================================
// TIER 1 — F6: Migration 0012 Standalone DDL, Idempotency & Constraints (5 Tests)
// ===========================================================================

#[test]
fn t1_f6_migration_0012_sql_standalone_idempotent_zero_do_blocks() {
    assert!(
        !MIGRATION_0012_SQL.contains("DO $$") && !MIGRATION_0012_SQL.contains("$$"),
        "Migration 0012 MUST NOT contain DO $$ blocks"
    );

    // Strip `--` comment lines and split on `;` -> verify exact 10 standalone DDL statements.
    let stripped: String = MIGRATION_0012_SQL
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    let statements: Vec<&str> = stripped
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(
        statements.len(),
        10,
        "expected exactly 10 standalone DDL statements in Migration 0012, got {}",
        statements.len()
    );

    for token in [
        "pending_approval",
        "chk_device_public_keys_status",
        "chk_device_public_keys_status_revoked_at",
        "account_root_identities",
        "device_roster_statements",
        "workspace_authority_statements",
        "workspace_wkek_epoch_commitments",
        "1952",
        "3309",
        "ed25519-mldsa65",
        "ON DELETE RESTRICT",
    ] {
        assert!(
            MIGRATION_0012_SQL.contains(token),
            "Migration 0012 SQL missing required token `{token}`"
        );
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f6_pg_migration_0012_applies_and_reapplies_idempotently() {
    let pool = connect_live_pg_pool(4).await;
    let id_store = PostgresIdentityStore::new(pool.clone());

    // Apply 3 times sequentially.
    for _ in 0..3 {
        id_store.migrate().await.expect("idempotent migrate");
    }

    let row = sqlx::query("SELECT version, name FROM _veil_schema_migrations WHERE version = 12")
        .fetch_one(&pool)
        .await
        .expect("migration 12 row");
    assert_eq!(row.get::<i64, _>("version"), 12);
    assert_eq!(
        row.get::<String, _>("name"),
        "0012_signed_rosters_and_workspace_authority"
    );

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _veil_schema_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(total >= 12);

    // Execute every standalone DDL statement inside a rolled-back transaction to prove direct SQL idempotency.
    let stripped: String = MIGRATION_0012_SQL
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut tx = pool.begin().await.unwrap();
    for stmt in stripped.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        sqlx::query(stmt).execute(&mut *tx).await.unwrap();
    }
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f6_pg_migration_0012_device_pending_approval_and_four_tables_roundtrip() {
    let pool = connect_live_pg_pool(4).await;
    let uid = unique_id("usr_m12_rt");
    let uname = format!("{uid}@veil.test");
    let dev_id = unique_id("dev_m12_rt");
    let ws = unique_id("ws_m12_rt");

    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status) VALUES ($1, $2, 'h', 'user', 'active')",
    )
    .bind(&uid)
    .bind(&uname)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO device_public_keys (device_id, user_id, public_key_x25519, public_key_ed25519, algorithm, status, revoked_at) \
         VALUES ($1, $2, $3, $4, 'x25519', 'pending_approval', NULL)",
    )
    .bind(&dev_id)
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .execute(&pool)
    .await
    .unwrap();

    // Insert account_root_identities omitting defaulted columns.
    sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519) VALUES ($1, $2)",
    )
    .bind(&uid)
    .bind(&[0x33u8; 32][..])
    .execute(&pool)
    .await
    .unwrap();

    let root_row = sqlx::query(
        "SELECT root_generation, signature_algorithm, current_roster_seq FROM account_root_identities WHERE user_id = $1",
    )
    .bind(&uid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(root_row.get::<i64, _>("root_generation"), 1);
    assert_eq!(root_row.get::<String, _>("signature_algorithm"), "ed25519");
    assert_eq!(root_row.get::<i64, _>("current_roster_seq"), 0);

    sqlx::query(
        "INSERT INTO device_roster_statements \
         (user_id, root_generation, roster_seq, prev_hash, statement_hash, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, 1, $2, $3, $4, $5, NOW())",
    )
    .bind(&uid)
    .bind(&[0u8; 32][..])
    .bind(&[0x44u8; 32][..])
    .bind(&[0xaa_u8, 0xbb][..])
    .bind(&[0x55u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();

    // Insert workspace_authority_statements omitting genesis_wk_version default.
    sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, $2, $3, $4, $5, $6, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x66u8; 32][..])
    .bind(&uid)
    .bind(&[0xcc_u8][..])
    .bind(&[0x77u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();
    let gen_wk: i32 = sqlx::query_scalar(
        "SELECT genesis_wk_version FROM workspace_authority_statements WHERE workspace_id = $1 AND authority_seq = 1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(gen_wk, 1);

    // Insert WKEK commitments for both (signer_roster_seq=0, NULL) and (signer_roster_seq=1, dev_id).
    sqlx::query(
        "INSERT INTO workspace_wkek_epoch_commitments \
         (workspace_id, wk_version, prev_commitment_hash, commitment_hash, authority_seq, authority_statement_hash, \
          wkek_key_commitment, recipient_devices_hash, wrap_posture, payload_cipher_suite, signer_user_id, \
          signer_root_generation, signer_roster_seq, signer_device_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, $2, $3, 1, $4, $5, $6, 'strict_pq_hybrid', 'aes-256-gcm', $7, 1, 0, NULL, $8, $9, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x81u8; 32][..])
    .bind(&[0x66u8; 32][..])
    .bind(&[0x82u8; 32][..])
    .bind(&[0x83u8; 32][..])
    .bind(&uid)
    .bind(&[0xdd_u8][..])
    .bind(&[0x84u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO workspace_wkek_epoch_commitments \
         (workspace_id, wk_version, prev_commitment_hash, commitment_hash, authority_seq, authority_statement_hash, \
          wkek_key_commitment, recipient_devices_hash, wrap_posture, payload_cipher_suite, signer_user_id, \
          signer_root_generation, signer_roster_seq, signer_device_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 2, $2, $3, 1, $4, $5, $6, 'mixed_classical', 'chacha20-poly1305', $7, 1, 1, $8, $9, $10, NOW())",
    )
    .bind(&ws)
    .bind(&[0x81u8; 32][..])
    .bind(&[0x91u8; 32][..])
    .bind(&[0x66u8; 32][..])
    .bind(&[0x92u8; 32][..])
    .bind(&[0x93u8; 32][..])
    .bind(&uid)
    .bind(&dev_id)
    .bind(&[0xee_u8][..])
    .bind(&[0x94u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f6_pg_migration_0012_phase2_mldsa65_valid_lengths_accepted() {
    let pool = connect_live_pg_pool(4).await;
    let uid = unique_id("usr_p2_ok");
    let uname = format!("{uid}@veil.test");
    let ws = unique_id("ws_p2_ok");
    let pq_pk = vec![0xab_u8; 1_952];
    let pq_sig = vec![0xcd_u8; 3_309];

    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status) VALUES ($1, $2, 'h', 'user', 'active')",
    )
    .bind(&uid)
    .bind(&uname)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519, signature_algorithm, pq_signing_pk) \
         VALUES ($1, $2, 'ed25519-mldsa65', $3)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .bind(&pq_pk)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO device_roster_statements \
         (user_id, root_generation, roster_seq, prev_hash, statement_hash, canonical_payload, signature_algorithm, signature, pq_signature, issued_at) \
         VALUES ($1, 1, 1, $2, $3, $4, 'ed25519-mldsa65', $5, $6, NOW())",
    )
    .bind(&uid)
    .bind(&[0u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .bind(&[0x01_u8][..])
    .bind(&[0x33u8; 64][..])
    .bind(&pq_sig)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature_algorithm, signature, pq_signature, issued_at) \
         VALUES ($1, 1, $2, $3, $4, $5, 'ed25519-mldsa65', $6, $7, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x44u8; 32][..])
    .bind(&uid)
    .bind(&[0x02_u8][..])
    .bind(&[0x55u8; 64][..])
    .bind(&pq_sig)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO workspace_wkek_epoch_commitments \
         (workspace_id, wk_version, prev_commitment_hash, commitment_hash, authority_seq, authority_statement_hash, \
          wkek_key_commitment, recipient_devices_hash, wrap_posture, payload_cipher_suite, signer_user_id, \
          signer_root_generation, signer_roster_seq, signer_device_id, canonical_payload, signature_algorithm, signature, pq_signature, issued_at) \
         VALUES ($1, 1, $2, $3, 1, $4, $5, $6, 'strict_pq_hybrid', 'aes-256-gcm', $7, 1, 0, NULL, $8, 'ed25519-mldsa65', $9, $10, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x66u8; 32][..])
    .bind(&[0x44u8; 32][..])
    .bind(&[0x77u8; 32][..])
    .bind(&[0x88u8; 32][..])
    .bind(&uid)
    .bind(&[0x03_u8][..])
    .bind(&[0x99u8; 64][..])
    .bind(&pq_sig)
    .execute(&pool)
    .await
    .unwrap();

    let pk_len: i32 = sqlx::query_scalar(
        "SELECT octet_length(pq_signing_pk) FROM account_root_identities WHERE user_id = $1",
    )
    .bind(&uid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pk_len, 1_952);

    let sig_len: i32 = sqlx::query_scalar(
        "SELECT octet_length(pq_signature) FROM workspace_wkek_epoch_commitments WHERE workspace_id = $1 AND wk_version = 1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sig_len, 3_309);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f6_pg_migration_0012_cascade_and_restrict_fk_semantics() {
    let pool = connect_live_pg_pool(4).await;
    let uid1 = unique_id("usr_fk_r");
    let uid2 = unique_id("usr_fk_c");
    let ws = unique_id("ws_fk_r");

    for u in [&uid1, &uid2] {
        sqlx::query(
            "INSERT INTO accounts (user_id, username, password_hash, role, status) VALUES ($1, $2, 'h', 'user', 'active')",
        )
        .bind(u)
        .bind(format!("{u}@veil.test"))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519) VALUES ($1, $2)",
        )
        .bind(u)
        .bind(&[0x11u8; 32][..])
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO device_roster_statements \
             (user_id, root_generation, roster_seq, prev_hash, statement_hash, canonical_payload, signature, issued_at) \
             VALUES ($1, 1, 1, $2, $3, $4, $5, NOW())",
        )
        .bind(u)
        .bind(&[0u8; 32][..])
        .bind(&[0x22u8; 32][..])
        .bind(&[0xaa_u8][..])
        .bind(&[0x33u8; 64][..])
        .execute(&pool)
        .await
        .unwrap();
    }

    // Authority + WKEK commitment on ws referencing uid1.
    sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, $2, $3, $4, $5, $6, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x44u8; 32][..])
    .bind(&uid1)
    .bind(&[0xbb_u8][..])
    .bind(&[0x55u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO workspace_wkek_epoch_commitments \
         (workspace_id, wk_version, prev_commitment_hash, commitment_hash, authority_seq, authority_statement_hash, \
          wkek_key_commitment, recipient_devices_hash, wrap_posture, payload_cipher_suite, signer_user_id, \
          signer_root_generation, signer_roster_seq, signer_device_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, $2, $3, 1, $4, $5, $6, 'strict_pq_hybrid', 'aes-256-gcm', $7, 1, 0, NULL, $8, $9, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x66u8; 32][..])
    .bind(&[0x44u8; 32][..])
    .bind(&[0x77u8; 32][..])
    .bind(&[0x88u8; 32][..])
    .bind(&uid1)
    .bind(&[0xcc_u8][..])
    .bind(&[0x99u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();

    // (a) Deleting referenced workspace_authority_statements MUST fail with 23503 (ON DELETE RESTRICT).
    let del_err = sqlx::query(
        "DELETE FROM workspace_authority_statements WHERE workspace_id = $1 AND authority_seq = 1",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&del_err, "23503", "ON DELETE RESTRICT on authority");

    // (b) Deleting uid2 from accounts MUST cascade-delete account_root_identities & device_roster_statements.
    sqlx::query("DELETE FROM accounts WHERE user_id = $1")
        .bind(&uid2)
        .execute(&pool)
        .await
        .unwrap();
    let root_cnt: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM account_root_identities WHERE user_id = $1")
            .bind(&uid2)
            .fetch_one(&pool)
            .await
            .unwrap();
    let roster_cnt: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM device_roster_statements WHERE user_id = $1")
            .bind(&uid2)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(root_cnt, 0);
    assert_eq!(roster_cnt, 0);
}

// ===========================================================================
// TIER 1 — F7: Store Parity & Lock Safety (5 Tests: 2 Non-Ignored + 3 Live-PG)
// ===========================================================================

#[tokio::test]
async fn t1_f7_in_memory_linked_triple_full_pillar1_and_pillar2_lifecycle() {
    let server = DualBackendServer::spawn_in_memory(true, true).await;
    run_full_pillar1_and_pillar2_lifecycle(&server).await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f7_pg_full_pillar1_and_pillar2_http_parity() {
    let pool = connect_live_pg_pool(8).await;
    let server = DualBackendServer::spawn_postgres(pool, true, true).await;
    run_full_pillar1_and_pillar2_lifecycle(&server).await;
}

#[tokio::test]
async fn t1_f7_in_memory_concurrent_pillar1_and_pillar2_zero_deadlocks() {
    let fut = async {
        let (identity, policy, kv) = InMemoryIdentityStore::new_linked_triple(64);
        let identity = Arc::new(identity);
        let policy = Arc::new(policy);
        let kv = Arc::new(kv);
        let now = Utc::now();

        for round in 0..15u32 {
            let alice_id = unique_id("mem_a");
            let bob_id = unique_id("mem_b");
            let ws_id = unique_id("mem_ws");
            identity
                .create_account(make_store_account(
                    &alice_id,
                    &format!("{alice_id}@v.t"),
                    now,
                ))
                .await
                .unwrap();
            identity
                .create_account(make_store_account(&bob_id, &format!("{bob_id}@v.t"), now))
                .await
                .unwrap();

            let dev_a1 = StressDevice::generate(
                &alice_id,
                &unique_id("dev_a1"),
                DeviceKeyStatus::Active,
                now,
            );
            let dev_a2 = StressDevice::generate(
                &alice_id,
                &unique_id("dev_a2"),
                DeviceKeyStatus::Active,
                now,
            );
            let dev_b1 =
                StressDevice::generate(&bob_id, &unique_id("dev_b1"), DeviceKeyStatus::Active, now);
            kv.register_device_key(dev_a1.record.clone()).await.unwrap();
            kv.register_device_key(dev_a2.record.clone()).await.unwrap();
            kv.register_device_key(dev_b1.record.clone()).await.unwrap();

            let rsk_a = gen_ed25519();
            let rsk_b = gen_ed25519();
            let (reg_a, ha1) = make_register_root_req(&alice_id, &rsk_a, &[&dev_a1, &dev_a2], now);
            kv.register_account_root_identity(reg_a).await.unwrap();
            let (reg_b, _) = make_register_root_req(&bob_id, &rsk_b, &[&dev_b1], now);
            kv.register_account_root_identity(reg_b).await.unwrap();

            // Pending dev_a3 for approval race.
            let dev_a3 = StressDevice::generate(
                &alice_id,
                &unique_id("dev_a3"),
                DeviceKeyStatus::PendingApproval,
                now,
            );
            kv.register_device_key(dev_a3.record.clone()).await.unwrap();

            let sess_a1 =
                make_store_session(&alice_id, Some(dev_a1.record.device_id.as_str()), now);
            let sess_a_unbound = make_store_session(&alice_id, None, now);
            let limits = SessionCreationLimits {
                max_active_per_user: 10,
                max_retained_per_user: 20,
            };
            identity
                .create_session(sess_a1.clone(), 1, limits)
                .await
                .unwrap();
            identity
                .create_session(sess_a_unbound.clone(), 1, limits)
                .await
                .unwrap();

            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: WorkspaceId::new(&ws_id).unwrap(),
                    resource_id: None,
                    user_id: UserId::new(&alice_id).unwrap(),
                    role: WorkspaceRole::Owner,
                    granted_by: UserId::new(&alice_id).unwrap(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
            let (auth1_req, ah1) = make_append_authority_req(
                &ws_id,
                1,
                [0u8; 32],
                &alice_id,
                &rsk_a,
                &[
                    (&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a),
                    (&bob_id, WorkspaceAuthorityRole::Admin, &rsk_b),
                ],
                now,
            );
            policy
                .append_workspace_authority_statement(auth1_req)
                .await
                .unwrap();

            let wkek1 = gen_secret_32();
            let comm1 = make_store_commitment_submission(
                &wkek1,
                &ws_id,
                1,
                [0u8; 32],
                1,
                ah1,
                &[&dev_a1, &dev_a2, &dev_b1],
                &dev_a1,
                1,
                1,
                now,
            );
            let ch1 = comm1.commitment_hash;
            kv.create_resource_with_envelopes_and_commitment(
                make_store_resource(
                    &ws_id,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &unique_id("blob_v1"),
                    &alice_id,
                    now,
                ),
                vec![
                    dev_a1.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
                    dev_a2.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
                    dev_b1.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
                ],
                Some(comm1),
                true,
            )
            .await
            .unwrap();

            // 12 Barrier-synchronized tasks covering the entire Lock DAG!
            let barrier = Arc::new(Barrier::new(12));
            let mut handles = Vec::with_capacity(12);

            // 1. reset_account_root_identity (Bob)
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let uid = bob_id.clone();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv
                        .reset_account_root_identity(ResetAccountRootRequest {
                            user_id: UserId::new(&uid).unwrap(),
                            signature_algorithm: SigningAlgorithm::Ed25519,
                            new_root_signing_pk_ed25519: *gen_ed25519()
                                .verifying_key()
                                .unwrap()
                                .as_bytes(),
                            new_pq_signing_pk: None,
                            now,
                        })
                        .await;
                    assert_no_pg_deadlock(&r, "inmem reset_root");
                }));
            }
            // 2. append_device_roster_statement (approve dev_a3)
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let mut ents = vec![
                    dev_a1.roster_entry(RosterDeviceStatus::Active, None),
                    dev_a2.roster_entry(RosterDeviceStatus::Active, None),
                    dev_a3.roster_entry(RosterDeviceStatus::Active, None),
                ];
                ents.sort_by(|x, y| x.device_id.as_bytes().cmp(y.device_id.as_bytes()));
                let st = sign_device_roster_statement(
                    UnsignedDeviceRosterStatement {
                        user_id: alice_id.clone(),
                        root_generation: 1,
                        roster_seq: 2,
                        prev_hash: ha1,
                        issued_at: now.timestamp(),
                        entries: ents,
                    },
                    &rsk_a,
                )
                .unwrap();
                let req = AppendDeviceRosterRequest {
                    user_id: UserId::new(&alice_id).unwrap(),
                    caller_device_id: dev_a1.record.device_id.clone(),
                    pending_recovery: None,
                    canonical_payload: encode_device_roster_transcript(&st).unwrap(),
                    statement_hash: hash_device_roster_statement(&st).unwrap(),
                    statement: st,
                    now,
                };
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv.append_device_roster_statement(req).await;
                    assert_no_pg_deadlock(&r, "inmem roster approve");
                }));
            }
            // 3. append_device_roster_statement (revoke dev_a2)
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let mut ents = vec![
                    dev_a1.roster_entry(RosterDeviceStatus::Active, None),
                    dev_a2.roster_entry(RosterDeviceStatus::Revoked, Some(now.timestamp())),
                ];
                ents.sort_by(|x, y| x.device_id.as_bytes().cmp(y.device_id.as_bytes()));
                let st = sign_device_roster_statement(
                    UnsignedDeviceRosterStatement {
                        user_id: alice_id.clone(),
                        root_generation: 1,
                        roster_seq: 2,
                        prev_hash: ha1,
                        issued_at: now.timestamp(),
                        entries: ents,
                    },
                    &rsk_a,
                )
                .unwrap();
                let req = AppendDeviceRosterRequest {
                    user_id: UserId::new(&alice_id).unwrap(),
                    caller_device_id: dev_a1.record.device_id.clone(),
                    pending_recovery: None,
                    canonical_payload: encode_device_roster_transcript(&st).unwrap(),
                    statement_hash: hash_device_roster_statement(&st).unwrap(),
                    statement: st,
                    now,
                };
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv.append_device_roster_statement(req).await;
                    assert_no_pg_deadlock(&r, "inmem roster revoke");
                }));
            }
            // 4. append_workspace_authority_statement (remove Bob)
            {
                let pol = policy.clone();
                let b = barrier.clone();
                let (req, _) = make_append_authority_req(
                    &ws_id,
                    2,
                    ah1,
                    &alice_id,
                    &rsk_a,
                    &[(&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
                    now,
                );
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = pol.append_workspace_authority_statement(req).await;
                    assert_no_pg_deadlock(&r, "inmem authority seq2");
                }));
            }
            // 5. store_wkek_epoch_commitment (duplicate v1)
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let ws_c = WorkspaceId::new(&ws_id).unwrap();
                let sub = make_store_commitment_submission(
                    &wkek1,
                    &ws_id,
                    1,
                    [0u8; 32],
                    1,
                    ah1,
                    &[&dev_a1, &dev_a2, &dev_b1],
                    &dev_a1,
                    1,
                    1,
                    now,
                );
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv.store_wkek_epoch_commitment(&ws_c, sub).await;
                    assert_no_pg_deadlock(&r, "inmem store commitment");
                }));
            }
            // 6. rotate_resource_keys_with_commitment
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let ws_c = WorkspaceId::new(&ws_id).unwrap();
                let res_c = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
                let wkek2 = gen_secret_32();
                let envs = vec![dev_a1.wrap_envelope(
                    &wkek2,
                    &ws_id,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    2,
                    now,
                )];
                let sub = make_store_commitment_submission(
                    &wkek2,
                    &ws_id,
                    2,
                    ch1,
                    1,
                    ah1,
                    &[&dev_a1],
                    &dev_a1,
                    1,
                    1,
                    now,
                );
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv
                        .rotate_resource_keys_with_commitment(
                            &ws_c,
                            &res_c,
                            BlobId::new(unique_id("blob_v2")).unwrap(),
                            2,
                            Some(1),
                            envs,
                            true,
                            Some(sub),
                            true,
                            now,
                        )
                        .await;
                    assert_no_pg_deadlock(&r, "inmem rotate");
                }));
            }
            // 7. store_wrapped_envelopes_batch (share)
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let ws_c = WorkspaceId::new(&ws_id).unwrap();
                let res_c = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
                let env =
                    dev_a2.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now);
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv
                        .store_wrapped_envelopes_batch(&ws_c, &res_c, vec![env], true)
                        .await;
                    assert_no_pg_deadlock(&r, "inmem share");
                }));
            }
            // 8. register_device_key (new device for Alice)
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let d_new = StressDevice::generate(
                    &alice_id,
                    &unique_id("dev_anew"),
                    DeviceKeyStatus::PendingApproval,
                    now,
                );
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv.register_device_key(d_new.record).await;
                    assert_no_pg_deadlock(&r, "inmem register device");
                }));
            }
            // 9. revoke_device_key (dev_a2)
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let did = dev_a2.record.device_id.clone();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv.revoke_device_key(&did, now).await;
                    assert_no_pg_deadlock(&r, "inmem revoke device");
                }));
            }
            // 10. revoke_account_and_all_keys (Bob)
            {
                let kv = kv.clone();
                let b = barrier.clone();
                let uid = UserId::new(&bob_id).unwrap();
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = kv.revoke_account_and_all_keys(&uid, now).await;
                    assert_no_pg_deadlock(&r, "inmem revoke account");
                }));
            }
            // 11. rotate_password_hash (Alice)
            {
                let id = identity.clone();
                let b = barrier.clone();
                let uid = UserId::new(&alice_id).unwrap();
                let keep_sid = sess_a1.session_id;
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = id
                        .rotate_password_hash(PasswordRotation {
                            user_id: uid,
                            expected_credentials_version: 1,
                            new_password_hash: format!("hash_r{round}"),
                            keep_session_id: keep_sid,
                            step_up_assertion_id: None,
                            now,
                        })
                        .await;
                    assert_no_pg_deadlock(&r, "inmem rotate password");
                }));
            }
            // 12. bind_session_device (sess_a_unbound -> dev_a2)
            {
                let id = identity.clone();
                let b = barrier.clone();
                let uid = UserId::new(&alice_id).unwrap();
                let did = dev_a2.record.device_id.clone();
                let sid = sess_a_unbound.session_id;
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let r = id.bind_session_device(sid, &uid, &did).await;
                    assert_no_pg_deadlock(&r, "inmem bind session");
                }));
            }

            for h in handles {
                h.await.expect("task join");
            }
        }
    };

    tokio::time::timeout(Duration::from_secs(30), fut)
        .await
        .expect("InMemory Lock DAG timed out — possible deadlock!");
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f7_pg_concurrent_authority_vs_manifest_rotate_and_share_serialized() {
    let pool = connect_live_pg_pool(16).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));

    for _ in 0..12u32 {
        let now = Utc::now();
        let alice_id = unique_id("pg_ars_a");
        let bob_id = unique_id("pg_ars_b");
        let ws_id = unique_id("pg_ars_ws");

        identity
            .create_account(make_store_account(
                &alice_id,
                &format!("{alice_id}@v.t"),
                now,
            ))
            .await
            .unwrap();
        identity
            .create_account(make_store_account(&bob_id, &format!("{bob_id}@v.t"), now))
            .await
            .unwrap();

        let dev_a =
            StressDevice::generate(&alice_id, &unique_id("dev_a"), DeviceKeyStatus::Active, now);
        let dev_b =
            StressDevice::generate(&bob_id, &unique_id("dev_b"), DeviceKeyStatus::Active, now);
        kv.register_device_key(dev_a.record.clone()).await.unwrap();
        kv.register_device_key(dev_b.record.clone()).await.unwrap();

        let rsk_a = gen_ed25519();
        let rsk_b = gen_ed25519();
        let (reg_a, _) = make_register_root_req(&alice_id, &rsk_a, &[&dev_a], now);
        kv.register_account_root_identity(reg_a).await.unwrap();
        let (reg_b, _) = make_register_root_req(&bob_id, &rsk_b, &[&dev_b], now);
        kv.register_account_root_identity(reg_b).await.unwrap();

        policy
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: WorkspaceId::new(&ws_id).unwrap(),
                resource_id: None,
                user_id: UserId::new(&alice_id).unwrap(),
                role: WorkspaceRole::Owner,
                granted_by: UserId::new(&alice_id).unwrap(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
        let (auth1_req, ah1) = make_append_authority_req(
            &ws_id,
            1,
            [0u8; 32],
            &alice_id,
            &rsk_a,
            &[
                (&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a),
                (&bob_id, WorkspaceAuthorityRole::Editor, &rsk_b),
            ],
            now,
        );
        policy
            .append_workspace_authority_statement(auth1_req)
            .await
            .unwrap();

        let wkek1 = gen_secret_32();
        let comm1 = make_store_commitment_submission(
            &wkek1,
            &ws_id,
            1,
            [0u8; 32],
            1,
            ah1,
            &[&dev_a, &dev_b],
            &dev_a,
            1,
            1,
            now,
        );
        let ch1 = comm1.commitment_hash;
        kv.create_resource_with_envelopes_and_commitment(
            make_store_resource(
                &ws_id,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &unique_id("blob_v1"),
                &alice_id,
                now,
            ),
            vec![
                dev_a.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
                dev_b.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
            ],
            Some(comm1),
            true,
        )
        .await
        .unwrap();

        let barrier = Arc::new(Barrier::new(3));

        // Task 1: authority seq=2 removing Bob.
        let p1 = policy.clone();
        let b1 = barrier.clone();
        let (auth2_req, _) = make_append_authority_req(
            &ws_id,
            2,
            ah1,
            &alice_id,
            &rsk_a,
            &[(&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
            now,
        );
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            let res = p1.append_workspace_authority_statement(auth2_req).await;
            assert_no_pg_deadlock(&res, "pg authority remove bob");
        });

        // Task 2: manifest rotate v1->v2 covering dev_a + dev_b.
        let kv2 = kv.clone();
        let b2 = barrier.clone();
        let ws2 = WorkspaceId::new(&ws_id).unwrap();
        let res2 = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let wkek2 = gen_secret_32();
        let rot_envs = vec![
            dev_a.wrap_envelope(&wkek2, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, now),
            dev_b.wrap_envelope(&wkek2, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, now),
        ];
        let comm2 = make_store_commitment_submission(
            &wkek2,
            &ws_id,
            2,
            ch1,
            1,
            ah1,
            &[&dev_a, &dev_b],
            &dev_a,
            1,
            1,
            now,
        );
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            let res = kv2
                .rotate_resource_keys_with_commitment(
                    &ws2,
                    &res2,
                    BlobId::new(unique_id("blob_v2")).unwrap(),
                    2,
                    Some(1),
                    rot_envs,
                    true,
                    Some(comm2),
                    true,
                    now,
                )
                .await;
            assert_no_pg_deadlock(&res, "pg manifest rotate");
        });

        // Task 3: manifest share to Bob.
        let kv3 = kv.clone();
        let b3 = barrier.clone();
        let ws3 = WorkspaceId::new(&ws_id).unwrap();
        let res3 = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let share_env = dev_b.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now);
        let t3 = tokio::spawn(async move {
            b3.wait().await;
            let res = kv3
                .store_wrapped_envelopes_batch(&ws3, &res3, vec![share_env], true)
                .await;
            assert_no_pg_deadlock(&res, "pg manifest share");
        });

        t1.await.unwrap();
        t2.await.unwrap();
        t3.await.unwrap();

        // Direct SQL invariant: Bob is removed from workspace_roles -> either manifest is stale OR Bob holds 0 active current-epoch envelopes!
        let leaked: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM opaque_resources r \
             JOIN wrapped_key_envelopes e \
               ON e.workspace_id = r.workspace_id \
              AND e.resource_id = r.resource_id \
              AND e.key_version = r.current_key_version \
             WHERE r.workspace_id = $1 \
               AND r.resource_id = $2 \
               AND r.wkek_epoch_status = 'active' \
               AND e.status = 'active' \
               AND e.recipient_user_id = $3 \
               AND NOT EXISTS ( \
                   SELECT 1 FROM workspace_roles wr \
                   WHERE wr.workspace_id = r.workspace_id \
                     AND wr.user_id = $3 \
                     AND wr.resource_id = '' \
               )",
        )
        .bind(&ws_id)
        .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
        .bind(&bob_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            leaked, 0,
            "removed member Bob leaked active current-epoch manifest envelope!"
        );
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t1_f7_pg_concurrent_roster_and_device_enroll_serialized_at_level_3b() {
    let pool = connect_live_pg_pool(16).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));

    for _ in 0..12u32 {
        let now = Utc::now();
        let alice_id = unique_id("pg_l3b_a");
        identity
            .create_account(make_store_account(
                &alice_id,
                &format!("{alice_id}@v.t"),
                now,
            ))
            .await
            .unwrap();

        let dev_a1 = StressDevice::generate(
            &alice_id,
            &unique_id("dev_a1"),
            DeviceKeyStatus::Active,
            now,
        );
        let dev_a2 = StressDevice::generate(
            &alice_id,
            &unique_id("dev_a2"),
            DeviceKeyStatus::Active,
            now,
        );
        kv.register_device_key(dev_a1.record.clone()).await.unwrap();
        kv.register_device_key(dev_a2.record.clone()).await.unwrap();

        let rsk = gen_ed25519();
        let (reg_req, h1) = make_register_root_req(&alice_id, &rsk, &[&dev_a1, &dev_a2], now);
        kv.register_account_root_identity(reg_req).await.unwrap();

        let sess = make_store_session(&alice_id, None, now);
        identity
            .create_session(
                sess.clone(),
                1,
                SessionCreationLimits {
                    max_active_per_user: 10,
                    max_retained_per_user: 20,
                },
            )
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(3));

        // Task 1: revoking roster statement revoking dev_a1.
        let kv1 = kv.clone();
        let b1 = barrier.clone();
        let mut ents = vec![
            dev_a1.roster_entry(RosterDeviceStatus::Revoked, Some(now.timestamp())),
            dev_a2.roster_entry(RosterDeviceStatus::Active, None),
        ];
        ents.sort_by(|x, y| x.device_id.as_bytes().cmp(y.device_id.as_bytes()));
        let s2 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: alice_id.clone(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: now.timestamp(),
                entries: ents,
            },
            &rsk,
        )
        .unwrap();
        let roster_req = AppendDeviceRosterRequest {
            user_id: UserId::new(&alice_id).unwrap(),
            caller_device_id: dev_a2.record.device_id.clone(),
            pending_recovery: None,
            canonical_payload: encode_device_roster_transcript(&s2).unwrap(),
            statement_hash: hash_device_roster_statement(&s2).unwrap(),
            statement: s2,
            now,
        };
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            let res = kv1.append_device_roster_statement(roster_req).await;
            assert_no_pg_deadlock(&res, "pg roster revoke");
        });

        // Task 2: register_device_key (dev_a3).
        let kv2 = kv.clone();
        let b2 = barrier.clone();
        let dev_a3 = StressDevice::generate(
            &alice_id,
            &unique_id("dev_a3"),
            DeviceKeyStatus::PendingApproval,
            now,
        );
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            let res = kv2.register_device_key(dev_a3.record).await;
            assert_no_pg_deadlock(&res, "pg enroll dev_a3");
        });

        // Task 3: bind_session_device (trying to bind fresh session to dev_a1).
        let id3 = identity.clone();
        let b3 = barrier.clone();
        let uid3 = UserId::new(&alice_id).unwrap();
        let did1 = dev_a1.record.device_id.clone();
        let sid3 = sess.session_id;
        let t3 = tokio::spawn(async move {
            b3.wait().await;
            let res = id3.bind_session_device(sid3, &uid3, &did1).await;
            assert_no_pg_deadlock(&res, "pg bind session to dev_a1");
        });

        t1.await.unwrap();
        t2.await.unwrap();
        t3.await.unwrap();

        let bad_sessions: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions s \
             JOIN device_public_keys d ON d.device_id = s.device_id \
             WHERE s.user_id = $1 AND s.revoked_at IS NULL AND d.status = 'revoked'",
        )
        .bind(&alice_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            bad_sessions, 0,
            "unrevoked session bound to revoked device!"
        );
    }
}

// ===========================================================================
// TIER 2 — F6: Migration 0012 CHECK & UNIQUE Constraints (5 Live-PG Tests)
// ===========================================================================

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f6_pg_migration_0012_device_status_and_revoked_at_check_constraints() {
    let pool = connect_live_pg_pool(4).await;
    let uid = unique_id("usr_t2f6a");
    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status) VALUES ($1, $2, 'h', 'user', 'active')",
    )
    .bind(&uid)
    .bind(format!("{uid}@veil.test"))
    .execute(&pool)
    .await
    .unwrap();

    // 1. status = 'unknown' -> 23514 (chk_device_public_keys_status).
    let err1 = sqlx::query(
        "INSERT INTO device_public_keys (device_id, user_id, public_key_x25519, algorithm, status, revoked_at) \
         VALUES ($1, $2, $3, 'x25519', 'unknown', NULL)",
    )
    .bind(unique_id("d1"))
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err1, "23514", "unknown status");

    // 2. ('pending_approval', NOW()) -> 23514.
    let err2 = sqlx::query(
        "INSERT INTO device_public_keys (device_id, user_id, public_key_x25519, algorithm, status, revoked_at) \
         VALUES ($1, $2, $3, 'x25519', 'pending_approval', NOW())",
    )
    .bind(unique_id("d2"))
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err2, "23514", "pending_approval with revoked_at");

    // 3. ('active', NOW()) -> 23514.
    let err3 = sqlx::query(
        "INSERT INTO device_public_keys (device_id, user_id, public_key_x25519, algorithm, status, revoked_at) \
         VALUES ($1, $2, $3, 'x25519', 'active', NOW())",
    )
    .bind(unique_id("d3"))
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err3, "23514", "active with revoked_at");

    // 4. ('revoked', NULL) -> 23514.
    let err4 = sqlx::query(
        "INSERT INTO device_public_keys (device_id, user_id, public_key_x25519, algorithm, status, revoked_at) \
         VALUES ($1, $2, $3, 'x25519', 'revoked', NULL)",
    )
    .bind(unique_id("d4"))
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err4, "23514", "revoked without revoked_at");
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f6_pg_migration_0012_root_identity_check_constraints() {
    let pool = connect_live_pg_pool(4).await;
    let uid = unique_id("usr_t2f6b");
    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status) VALUES ($1, $2, 'h', 'user', 'active')",
    )
    .bind(&uid)
    .bind(format!("{uid}@veil.test"))
    .execute(&pool)
    .await
    .unwrap();

    // 1. root_generation = 0
    let e1 = sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_generation, root_signing_pk_ed25519) VALUES ($1, 0, $2)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e1, "23514", "root_generation=0");

    // 2. 31-byte root_signing_pk_ed25519
    let e2 = sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519) VALUES ($1, $2)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 31][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e2, "23514", "31B root pk");

    // 3. ('ed25519', non-null 1952B pq_signing_pk)
    let e3 = sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519, signature_algorithm, pq_signing_pk) \
         VALUES ($1, $2, 'ed25519', $3)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .bind(&vec![0xaa_u8; 1_952][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e3, "23514", "ed25519 with pq_signing_pk");

    // 4. ('ed25519-mldsa65', NULL)
    let e4 = sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519, signature_algorithm, pq_signing_pk) \
         VALUES ($1, $2, 'ed25519-mldsa65', NULL)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e4, "23514", "mldsa65 with null pq_signing_pk");

    // 5. ('ed25519-mldsa65', 1951B)
    let e5 = sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519, signature_algorithm, pq_signing_pk) \
         VALUES ($1, $2, 'ed25519-mldsa65', $3)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .bind(&vec![0xaa_u8; 1_951][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e5, "23514", "mldsa65 1951B pq_signing_pk");

    // 5b. ('ed25519-mldsa65', 1953B)
    let e5b = sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519, signature_algorithm, pq_signing_pk) \
         VALUES ($1, $2, 'ed25519-mldsa65', $3)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .bind(&vec![0xaa_u8; 1_953][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e5b, "23514", "mldsa65 1953B pq_signing_pk");

    // 6. current_roster_seq = -1
    let e6 = sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519, current_roster_seq) VALUES ($1, $2, -1)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e6, "23514", "current_roster_seq=-1");

    // 7. 16-byte current_roster_hash
    let e7 = sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519, current_roster_hash) VALUES ($1, $2, $3)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .bind(&[0x22u8; 16][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e7, "23514", "16B current_roster_hash");
}

type BadRosterCase<'a> = (i64, Vec<u8>, Vec<u8>, &'a str, Option<Vec<u8>>, &'a str);

type BadCommitmentCase<'a> = (
    i32,
    &'a str,
    &'a str,
    i64,
    i64,
    Option<&'a str>,
    &'a str,
    Option<Vec<u8>>,
    &'a str,
);

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f6_pg_migration_0012_roster_and_authority_pq_and_length_checks() {
    let pool = connect_live_pg_pool(4).await;
    let uid = unique_id("usr_t2f6c");
    let ws = unique_id("ws_t2f6c");
    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status) VALUES ($1, $2, 'h', 'user', 'active')",
    )
    .bind(&uid)
    .bind(format!("{uid}@veil.test"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519) VALUES ($1, $2)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap();

    // Device roster statement CHECK failures:
    let bad_roster_cases: Vec<BadRosterCase<'_>> = vec![
        (0, vec![1], vec![0xaa; 64], "ed25519", None, "roster_seq=0"),
        (1, vec![], vec![0xaa; 64], "ed25519", None, "empty payload"),
        (1, vec![1], vec![0xaa; 63], "ed25519", None, "63B sig"),
        (
            1,
            vec![1],
            vec![0xaa; 64],
            "ed25519",
            Some(vec![0xbb; 3_309]),
            "ed25519 w/ pq_sig",
        ),
        (
            1,
            vec![1],
            vec![0xaa; 64],
            "ed25519-mldsa65",
            Some(vec![0xbb; 3_308]),
            "3308B pq_sig",
        ),
        (
            1,
            vec![1],
            vec![0xaa; 64],
            "ed25519-mldsa65",
            Some(vec![0xbb; 3_310]),
            "3310B pq_sig",
        ),
        (
            1,
            vec![1],
            vec![0xaa; 64],
            "ed25519-mldsa65",
            None,
            "mldsa65 w/ NULL pq_sig",
        ),
    ];
    for (seq, payload, sig, alg, pq_sig, label) in bad_roster_cases {
        let err = sqlx::query(
            "INSERT INTO device_roster_statements \
             (user_id, root_generation, roster_seq, prev_hash, statement_hash, canonical_payload, signature_algorithm, signature, pq_signature, issued_at) \
             VALUES ($1, 1, $2, $3, $4, $5, $6, $7, $8, NOW())",
        )
        .bind(&uid)
        .bind(seq)
        .bind(&[0u8; 32][..])
        .bind(&[0x22u8; 32][..])
        .bind(&payload)
        .bind(alg)
        .bind(&sig)
        .bind(&pq_sig)
        .execute(&pool)
        .await
        .unwrap_err();
        assert_pg_sqlstate(&err, "23514", label);
    }

    // Authority statement CHECK failures: genesis_wk_version=0, authority_seq=0, and all 4 Phase-2 pq_signature bounds.
    let err_g0 = sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, genesis_wk_version, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, 0, $2, $3, $4, $5, $6, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x33u8; 32][..])
    .bind(&uid)
    .bind(&[0x01_u8][..])
    .bind(&[0x44u8; 64][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err_g0, "23514", "genesis_wk_version=0");

    let err_s0 = sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, genesis_wk_version, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 0, 1, $2, $3, $4, $5, $6, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x33u8; 32][..])
    .bind(&uid)
    .bind(&[0x01_u8][..])
    .bind(&[0x44u8; 64][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err_s0, "23514", "authority_seq=0");

    let bad_authority_pq_cases: Vec<(&str, Option<Vec<u8>>, &str)> = vec![
        (
            "ed25519",
            Some(vec![0xbb_u8; 3_309]),
            "authority ed25519 w/ pq_sig",
        ),
        ("ed25519-mldsa65", None, "authority mldsa65 w/ NULL pq_sig"),
        (
            "ed25519-mldsa65",
            Some(vec![0xbb_u8; 3_308]),
            "authority mldsa65 3308B pq_sig",
        ),
        (
            "ed25519-mldsa65",
            Some(vec![0xbb_u8; 3_310]),
            "authority mldsa65 3310B pq_sig",
        ),
    ];
    for (alg, pq_sig, label) in bad_authority_pq_cases {
        let err = sqlx::query(
            "INSERT INTO workspace_authority_statements \
             (workspace_id, authority_seq, genesis_wk_version, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature_algorithm, signature, pq_signature, issued_at) \
             VALUES ($1, 1, 1, $2, $3, $4, $5, $6, $7, $8, NOW())",
        )
        .bind(&ws)
        .bind(&[0u8; 32][..])
        .bind(&[0x33u8; 32][..])
        .bind(&uid)
        .bind(&[0x01_u8][..])
        .bind(alg)
        .bind(&[0x44u8; 64][..])
        .bind(&pq_sig)
        .execute(&pool)
        .await
        .unwrap_err();
        assert_pg_sqlstate(&err, "23514", label);
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f6_pg_migration_0012_wkek_commitment_signer_and_enum_checks() {
    let pool = connect_live_pg_pool(4).await;
    let uid = unique_id("usr_t2f6d");
    let dev_id = unique_id("dev_t2f6d");
    let ws = unique_id("ws_t2f6d");

    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status) VALUES ($1, $2, 'h', 'user', 'active')",
    )
    .bind(&uid)
    .bind(format!("{uid}@veil.test"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO device_public_keys (device_id, user_id, public_key_x25519, algorithm, status, revoked_at) \
         VALUES ($1, $2, $3, 'x25519', 'active', NULL)",
    )
    .bind(&dev_id)
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, $2, $3, $4, $5, $6, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&[0x22u8; 32][..])
    .bind(&uid)
    .bind(&[0x01_u8][..])
    .bind(&[0x33u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();

    let cases: Vec<BadCommitmentCase<'_>> = vec![
        (
            1,
            "strict_pq_hybrid",
            "aes-256-gcm",
            1,
            1,
            None,
            "ed25519",
            None,
            "NULL dev w/ seq=1",
        ),
        (
            1,
            "strict_pq_hybrid",
            "aes-256-gcm",
            1,
            0,
            Some(dev_id.as_str()),
            "ed25519",
            None,
            "dev w/ seq=0",
        ),
        (
            1,
            "none",
            "aes-256-gcm",
            1,
            0,
            None,
            "ed25519",
            None,
            "bad wrap_posture",
        ),
        (
            1,
            "strict_pq_hybrid",
            "rc4",
            1,
            0,
            None,
            "ed25519",
            None,
            "bad cipher_suite",
        ),
        (
            0,
            "strict_pq_hybrid",
            "aes-256-gcm",
            1,
            0,
            None,
            "ed25519",
            None,
            "wk_version=0",
        ),
        (
            1,
            "strict_pq_hybrid",
            "aes-256-gcm",
            0,
            0,
            None,
            "ed25519",
            None,
            "signer_root_gen=0",
        ),
        (
            1,
            "strict_pq_hybrid",
            "aes-256-gcm",
            1,
            0,
            None,
            "ed25519",
            Some(vec![0xaa; 3_309]),
            "ed25519 w/ pq_sig",
        ),
        (
            1,
            "strict_pq_hybrid",
            "aes-256-gcm",
            1,
            0,
            None,
            "ed25519-mldsa65",
            None,
            "mldsa65 w/ NULL pq_sig",
        ),
        (
            1,
            "strict_pq_hybrid",
            "aes-256-gcm",
            1,
            0,
            None,
            "ed25519-mldsa65",
            Some(vec![0xaa; 3_308]),
            "3308B pq_sig",
        ),
        (
            1,
            "strict_pq_hybrid",
            "aes-256-gcm",
            1,
            0,
            None,
            "ed25519-mldsa65",
            Some(vec![0xaa; 3_310]),
            "3310B pq_sig",
        ),
    ];
    for (wk_ver, posture, suite, rgen, rseq, sdev, alg, pq_sig, label) in cases {
        let err = sqlx::query(
            "INSERT INTO workspace_wkek_epoch_commitments \
             (workspace_id, wk_version, prev_commitment_hash, commitment_hash, authority_seq, authority_statement_hash, \
              wkek_key_commitment, recipient_devices_hash, wrap_posture, payload_cipher_suite, signer_user_id, \
              signer_root_generation, signer_roster_seq, signer_device_id, canonical_payload, signature_algorithm, signature, pq_signature, issued_at) \
             VALUES ($1, $2, $3, $4, 1, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, NOW())",
        )
        .bind(&ws)
        .bind(wk_ver)
        .bind(&[0u8; 32][..])
        .bind(&[0x44u8; 32][..])
        .bind(&[0x22u8; 32][..])
        .bind(&[0x55u8; 32][..])
        .bind(&[0x66u8; 32][..])
        .bind(posture)
        .bind(suite)
        .bind(&uid)
        .bind(rgen)
        .bind(rseq)
        .bind(sdev)
        .bind(&[0x01_u8][..])
        .bind(alg)
        .bind(&[0x77u8; 64][..])
        .bind(&pq_sig)
        .execute(&pool)
        .await
        .unwrap_err();
        assert_pg_sqlstate(&err, "23514", label);
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f6_pg_migration_0012_unique_hash_constraints_reject_equivocation() {
    let pool = connect_live_pg_pool(4).await;
    let uid = unique_id("usr_t2f6e");
    let ws = unique_id("ws_t2f6e");

    sqlx::query(
        "INSERT INTO accounts (user_id, username, password_hash, role, status) VALUES ($1, $2, 'h', 'user', 'active')",
    )
    .bind(&uid)
    .bind(format!("{uid}@veil.test"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO account_root_identities (user_id, root_signing_pk_ed25519) VALUES ($1, $2)",
    )
    .bind(&uid)
    .bind(&[0x11u8; 32][..])
    .execute(&pool)
    .await
    .unwrap();

    // 1. Duplicate (user_id, root_generation, statement_hash) in device_roster_statements -> 23505.
    let dup_hash = [0x91u8; 32];
    sqlx::query(
        "INSERT INTO device_roster_statements \
         (user_id, root_generation, roster_seq, prev_hash, statement_hash, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, 1, $2, $3, $4, $5, NOW())",
    )
    .bind(&uid)
    .bind(&[0u8; 32][..])
    .bind(&dup_hash[..])
    .bind(&[0x01_u8][..])
    .bind(&[0x22u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();
    let e_r = sqlx::query(
        "INSERT INTO device_roster_statements \
         (user_id, root_generation, roster_seq, prev_hash, statement_hash, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, 2, $2, $3, $4, $5, NOW())",
    )
    .bind(&uid)
    .bind(&dup_hash[..])
    .bind(&dup_hash[..])
    .bind(&[0x02_u8][..])
    .bind(&[0x22u8; 64][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_r, "23505", "roster hash equivocation");

    // 2. Duplicate (workspace_id, authority_statement_hash) in workspace_authority_statements -> 23505.
    let dup_auth = [0x92u8; 32];
    sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, $2, $3, $4, $5, $6, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&dup_auth[..])
    .bind(&uid)
    .bind(&[0x01_u8][..])
    .bind(&[0x33u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();
    let e_a = sqlx::query(
        "INSERT INTO workspace_authority_statements \
         (workspace_id, authority_seq, prev_hash, authority_statement_hash, signer_user_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 2, $2, $3, $4, $5, $6, NOW())",
    )
    .bind(&ws)
    .bind(&dup_auth[..])
    .bind(&dup_auth[..])
    .bind(&uid)
    .bind(&[0x02_u8][..])
    .bind(&[0x33u8; 64][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_a, "23505", "authority hash equivocation");

    // 3. Duplicate (workspace_id, commitment_hash) in workspace_wkek_epoch_commitments -> 23505.
    let dup_comm = [0x93u8; 32];
    sqlx::query(
        "INSERT INTO workspace_wkek_epoch_commitments \
         (workspace_id, wk_version, prev_commitment_hash, commitment_hash, authority_seq, authority_statement_hash, \
          wkek_key_commitment, recipient_devices_hash, wrap_posture, payload_cipher_suite, signer_user_id, \
          signer_root_generation, signer_roster_seq, signer_device_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 1, $2, $3, 1, $4, $5, $6, 'strict_pq_hybrid', 'aes-256-gcm', $7, 1, 0, NULL, $8, $9, NOW())",
    )
    .bind(&ws)
    .bind(&[0u8; 32][..])
    .bind(&dup_comm[..])
    .bind(&dup_auth[..])
    .bind(&[0x44u8; 32][..])
    .bind(&[0x55u8; 32][..])
    .bind(&uid)
    .bind(&[0x01_u8][..])
    .bind(&[0x66u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();
    let e_c = sqlx::query(
        "INSERT INTO workspace_wkek_epoch_commitments \
         (workspace_id, wk_version, prev_commitment_hash, commitment_hash, authority_seq, authority_statement_hash, \
          wkek_key_commitment, recipient_devices_hash, wrap_posture, payload_cipher_suite, signer_user_id, \
          signer_root_generation, signer_roster_seq, signer_device_id, canonical_payload, signature, issued_at) \
         VALUES ($1, 2, $2, $3, 1, $4, $5, $6, 'strict_pq_hybrid', 'aes-256-gcm', $7, 1, 0, NULL, $8, $9, NOW())",
    )
    .bind(&ws)
    .bind(&dup_comm[..])
    .bind(&dup_comm[..])
    .bind(&dup_auth[..])
    .bind(&[0x44u8; 32][..])
    .bind(&[0x55u8; 32][..])
    .bind(&uid)
    .bind(&[0x02_u8][..])
    .bind(&[0x66u8; 64][..])
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&e_c, "23505", "commitment hash equivocation");
}

// ===========================================================================
// TIER 2 — F7: Parity Matrix & 4-Way Live-PG Uniqueness Races (5 Live-PG Tests)
// ===========================================================================

async fn run_rejection_matrix(server: &DualBackendServer) -> Vec<(&'static str, u16, String)> {
    let mut out = Vec::new();
    let mut push = |label: &'static str, st: u16, body: Value| {
        let code = body["error"]["code"]
            .as_str()
            .unwrap_or("<NONE>")
            .to_owned();
        out.push((label, st, code));
    };

    let admin = provision_isolated_admin(server, "adm_mat").await;
    let alice = provision_http_user(server, "alice_mat").await;
    let bob = provision_http_user(server, "bob_mat").await;
    let outsider = provision_http_user(server, "out_mat").await;

    let dev_adm = enroll_http_device(server, &admin, &unique_id("dev_adm"), true).await;
    let dev_a1 = enroll_http_device(server, &alice, &unique_id("dev_a1"), true).await;
    let dev_b1 = enroll_http_device(server, &bob, &unique_id("dev_b1"), false).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();

    let sa1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a1.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let ha1 = hash_device_roster_statement(&sa1).unwrap();
    let root_body = json!({
        "signature_algorithm": "ed25519",
        "root_public_key_b64": BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes()),
        "genesis_statement": http_roster_to_json(&sa1),
    });
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a1),
        Some(&root_body),
    )
    .await;
    assert_eq!(st, 201);

    // 1. Duplicate root -> 409 ROOT_IDENTITY_ALREADY_EXISTS.
    let (st, b) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a1),
        Some(&root_body),
    )
    .await;
    push("dup_root", st, b);

    // 2. Duplicate roster_seq=1 -> 409 ROSTER_SEQUENCE_CONFLICT.
    let (st, b) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a1),
        Some(&http_roster_to_json(&sa1)),
    )
    .await;
    push("dup_roster_seq", st, b);

    // 3. Pending device DPoP on non-roster route -> 403 DPOP_DEVICE_REVOKED.
    let alice_s2 = login_fresh_http_session(server, &alice).await;
    let dev_a2 = enroll_http_device(server, &alice_s2, &unique_id("dev_a2"), true).await;
    let (st, b) = send_http_dpop(
        server,
        Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id={}",
            alice.user_id, dev_a2.device_id
        ),
        &alice_s2,
        Some(&dev_a2),
        None,
    )
    .await;
    push("pending_non_roster_dpop", st, b);

    // 4. Pending device DPoP on roster NOT revoking active dev_a1 -> 403 DPOP_DEVICE_REVOKED.
    let mut ents2 = vec![
        dev_a1.to_roster_entry(RosterDeviceStatus::Active, None),
        dev_a2.to_roster_entry(RosterDeviceStatus::Active, None),
    ];
    ents2.sort_by(|x, y| x.device_id.as_bytes().cmp(y.device_id.as_bytes()));
    let sa2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: ha1,
            issued_at: server.clock.now().timestamp(),
            entries: ents2,
        },
        &rsk_a,
    )
    .unwrap();
    let (st, b) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/roster",
        &alice_s2,
        Some(&dev_a2),
        Some(&http_roster_to_json(&sa2)),
    )
    .await;
    push("pending_non_revoking_roster", st, b);

    // Register Bob root & workspace authority.
    let sb1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_b1.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_b,
    )
    .unwrap();
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        "/v1/identity/root",
        &bob,
        Some(&dev_b1),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_b.verifying_key().unwrap().as_bytes()),
            "genesis_statement": http_roster_to_json(&sb1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let ws = unique_id("ws_mat");
    let auth0 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let ah0 = hash_workspace_authority_statement(&auth0).unwrap();
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&http_authority_to_json(&auth0)),
    )
    .await;
    assert_eq!(st, 201);

    let mut members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members.sort_by(|x, y| x.user_id.as_bytes().cmp(y.user_id.as_bytes()));
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: ah0,
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members,
        },
        &rsk_a,
    )
    .unwrap();
    let ah1 = hash_workspace_authority_statement(&auth1).unwrap();
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&http_authority_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201);

    // 5. Sole Owner demoting self -> 409 LAST_WORKSPACE_OWNER.
    let mut demote_members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    demote_members.sort_by(|x, y| x.user_id.as_bytes().cmp(y.user_id.as_bytes()));
    let mut demote_stmt = WorkspaceAuthorityStatement {
        format_version: 1,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: ws.clone(),
        authority_seq: 3,
        genesis_wk_version: 1,
        prev_hash: ah1,
        signer_user_id: alice.user_id.clone(),
        signer_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        issued_at: server.clock.now().timestamp(),
        members: demote_members,
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    };
    let t = encode_workspace_authority_transcript(&demote_stmt).unwrap();
    demote_stmt.signature = rsk_a.sign(&t).unwrap();
    let (st, b) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&http_authority_to_json(&demote_stmt)),
    )
    .await;
    push("last_owner", st, b);

    // 6. Admin promoting self to Owner -> 403 FORBIDDEN.
    let mut esc_members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    esc_members.sort_by(|x, y| x.user_id.as_bytes().cmp(y.user_id.as_bytes()));
    let esc_stmt = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: ah1,
            signer_user_id: bob.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: esc_members,
        },
        &rsk_b,
    )
    .unwrap();
    let (st, b) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &bob,
        Some(&dev_b1),
        Some(&http_authority_to_json(&esc_stmt)),
    )
    .await;
    push("admin_touches_owner", st, b);

    // 7. Legacy workspace role lockout -> 409 SIGNED_AUTHORITY_REQUIRED.
    let (st, b) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": outsider.user_id, "role": "viewer" })),
    )
    .await;
    push("legacy_role_lockout", st, b);

    // 8. Manifest + strict_pq_hybrid commitment, then duplicate commitment -> 409 WKEK_COMMITMENT_CONFLICT.
    let wkek1 = gen_secret_32();
    let comm1 = build_http_commitment(
        &wkek1,
        &ws,
        1,
        [0u8; 32],
        2,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &alice.user_id,
        1,
        1,
        Some(&dev_a1.device_id),
        &dev_a1.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "current_blob_id": unique_id("blob_m1"),
            "key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [build_http_envelope_json(&wkek1, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": http_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, b) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &alice,
        Some(&dev_a1),
        Some(&http_commitment_to_json(&comm1)),
    )
    .await;
    push("dup_wkek_commitment", st, b);

    // 9. Classical /share on strict_pq_hybrid epoch -> 400 PQ_HYBRID_KEM_REQUIRED.
    let (st, b) = send_http_dpop(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "device_id": dev_a1.device_id,
            "envelopes": [build_http_envelope_json(&wkek1, &dev_b1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, true)],
        })),
    )
    .await;
    push("classical_share_strict_pq", st, b);

    // 10. Anti-oracle historical signer for outsider -> 403 FORBIDDEN.
    let resp = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/{}/roster",
            server.base_url, outsider.user_id
        ))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .send()
        .await
        .unwrap();
    let st = resp.status().as_u16();
    let b: Value = resp.json().await.unwrap();
    push("anti_oracle_hist_signer", st, b);

    out
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f7_in_memory_vs_pg_error_code_parity_for_all_story_3_rejections() {
    let mem_srv = DualBackendServer::spawn_in_memory(false, false).await;
    let pool = connect_live_pg_pool(8).await;
    let pg_srv = DualBackendServer::spawn_postgres(pool, false, false).await;

    let mem_results = run_rejection_matrix(&mem_srv).await;
    let pg_results = run_rejection_matrix(&pg_srv).await;
    assert_eq!(
        mem_results, pg_results,
        "InMemory vs PostgreSQL rejection parity diverged!"
    );
    assert_eq!(mem_results.len(), 10);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f7_pg_concurrent_double_roster_seq_exactly_one_wins() {
    let pool = connect_live_pg_pool(16).await;
    let server = Arc::new(DualBackendServer::spawn_postgres(pool, false, false).await);
    let alice = Arc::new(provision_http_user(&server, "alice_dbl_r").await);
    let dev_a = Arc::new(enroll_http_device(&server, &alice, &unique_id("dev_a"), true).await);
    let rsk = Arc::new(gen_ed25519());

    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk,
    )
    .unwrap();
    let h1 = hash_device_roster_statement(&s1).unwrap();
    let (st, _) = send_http_dpop(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk.verifying_key().unwrap().as_bytes()),
            "genesis_statement": http_roster_to_json(&s1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // 4 competing distinct valid roster_seq=2 statements (distinct issued_at).
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    let base_ts = server.clock.now().timestamp();
    for i in 0..4i64 {
        let srv = server.clone();
        let act = alice.clone();
        let dev = dev_a.clone();
        let rsk = rsk.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            let s2 = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: act.user_id.clone(),
                    root_generation: 1,
                    roster_seq: 2,
                    prev_hash: h1,
                    issued_at: base_ts + i,
                    entries: vec![dev.to_roster_entry(RosterDeviceStatus::Active, None)],
                },
                &rsk,
            )
            .unwrap();
            let payload = http_roster_to_json(&s2);
            b.wait().await;
            let (st, body) = send_http_dpop(
                &srv,
                Method::POST,
                "/v1/identity/roster",
                &act,
                Some(&dev),
                Some(&payload),
            )
            .await;
            assert_no_http_deadlock(st, &body, "double roster_seq");
            (st, body["error"]["code"].as_str().map(str::to_owned))
        }));
    }

    let mut wins = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        let (st, code) = h.await.unwrap();
        if st == 201 {
            wins += 1;
        } else {
            assert_eq!(st, 409);
            assert_eq!(code.as_deref(), Some("ROSTER_SEQUENCE_CONFLICT"));
            conflicts += 1;
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(conflicts, 3);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f7_pg_concurrent_double_authority_seq_exactly_one_wins() {
    let pool = connect_live_pg_pool(16).await;
    let server = Arc::new(DualBackendServer::spawn_postgres(pool, false, false).await);
    let alice = Arc::new(provision_http_user(&server, "alice_dbl_a").await);
    let dev_a = Arc::new(enroll_http_device(&server, &alice, &unique_id("dev_a"), true).await);
    let rsk = Arc::new(gen_ed25519());

    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk,
    )
    .unwrap();
    let (st, _) = send_http_dpop(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk.verifying_key().unwrap().as_bytes()),
            "genesis_statement": http_roster_to_json(&s1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let ws = unique_id("ws_dbl_a");
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk,
    )
    .unwrap();
    let ah1 = hash_workspace_authority_statement(&auth1).unwrap();
    let (st, _) = send_http_dpop(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&http_authority_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201);

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    let base_ts = server.clock.now().timestamp();
    for i in 0..4i64 {
        let srv = server.clone();
        let act = alice.clone();
        let dev = dev_a.clone();
        let rsk = rsk.clone();
        let ws = ws.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            let a2 = sign_workspace_authority_statement(
                UnsignedWorkspaceAuthorityStatement {
                    workspace_id: ws.clone(),
                    authority_seq: 2,
                    genesis_wk_version: 1,
                    prev_hash: ah1,
                    signer_user_id: act.user_id.clone(),
                    issued_at: base_ts + i,
                    members: vec![WorkspaceAuthorityMember {
                        user_id: act.user_id.clone(),
                        role: WorkspaceAuthorityRole::Owner,
                        member_root_pk: rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    }],
                },
                &rsk,
            )
            .unwrap();
            let payload = http_authority_to_json(&a2);
            b.wait().await;
            let (st, body) = send_http_dpop(
                &srv,
                Method::POST,
                &format!("/v1/workspaces/{ws}/authority"),
                &act,
                Some(&dev),
                Some(&payload),
            )
            .await;
            assert_no_http_deadlock(st, &body, "double authority_seq");
            (st, body["error"]["code"].as_str().map(str::to_owned))
        }));
    }

    let mut wins = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        let (st, code) = h.await.unwrap();
        if st == 201 {
            wins += 1;
        } else {
            assert_eq!(st, 409);
            assert_eq!(code.as_deref(), Some("AUTHORITY_SEQUENCE_CONFLICT"));
            conflicts += 1;
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(conflicts, 3);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f7_pg_concurrent_double_wkek_commitment_same_version_exactly_one_wins() {
    let pool = connect_live_pg_pool(16).await;
    let pg_kv = PostgresKeyVaultStore::new(pool.clone());
    let server = Arc::new(DualBackendServer::spawn_postgres(pool, false, false).await);
    let alice = Arc::new(provision_http_user(&server, "alice_dbl_c").await);
    let dev_a = Arc::new(enroll_http_device(&server, &alice, &unique_id("dev_a"), true).await);
    let rsk = Arc::new(gen_ed25519());

    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk,
    )
    .unwrap();
    let (st, _) = send_http_dpop(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk.verifying_key().unwrap().as_bytes()),
            "genesis_statement": http_roster_to_json(&s1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let ws = unique_id("ws_dbl_c");
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk,
    )
    .unwrap();
    let ah1 = hash_workspace_authority_statement(&auth1).unwrap();
    let (st, _) = send_http_dpop(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&http_authority_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201);

    let wkek1 = Arc::new(gen_secret_32());
    let seed_now = server.clock.now();
    pg_kv
        .create_opaque_resource(make_store_resource(
            &ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &unique_id("blob_c1"),
            &alice.user_id,
            seed_now,
        ))
        .await
        .unwrap();
    let HttpDeviceKem::Hybrid(ref kp) = dev_a.kem else {
        panic!("expected hybrid device");
    };
    let aad = format!("{ws}:{WORKSPACE_MANIFEST_RESOURCE_ID}:v1");
    let wrapped = wrap_key_hybrid_with_options(
        &wkek1,
        kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 1,
            aad: aad.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (ct, tag) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    pg_kv
        .store_wrapped_envelope(WrappedKeyEnvelopeRecord {
            envelope_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(&ws).unwrap(),
            resource_id: ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
            key_version: 1,
            recipient_user_id: UserId::new(&alice.user_id).unwrap(),
            recipient_device_id: DeviceId::new(&dev_a.device_id).unwrap(),
            wrap_algorithm: wrapped.algorithm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            ephemeral_public_key: wrapped.ephemeral_public_key.try_into().unwrap(),
            kem_ciphertext: wrapped.kem_ciphertext,
            nonce: wrapped.nonce.try_into().unwrap(),
            wrapped_key_ciphertext: ct.to_vec(),
            integrity_tag: tag.try_into().unwrap(),
            aad_context: aad.into_bytes(),
            status: WrappedEnvelopeStatus::Active,
            created_at: seed_now,
            revoked_at: None,
        })
        .await
        .unwrap();

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    let base_ts = server.clock.now().timestamp();
    for i in 0..4i64 {
        let srv = server.clone();
        let act = alice.clone();
        let dev = dev_a.clone();
        let ws = ws.clone();
        let wkek = wkek1.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            let comm = build_http_commitment(
                &wkek,
                &ws,
                1,
                [0u8; 32],
                1,
                ah1,
                WkekWrapPosture::StrictPqHybrid,
                &[dev.as_ref()],
                &act.user_id,
                1,
                1,
                Some(&dev.device_id),
                &dev.dsk,
                base_ts + i,
            );
            let payload = http_commitment_to_json(&comm);
            b.wait().await;
            let (st, body) = send_http_dpop(
                &srv,
                Method::POST,
                &format!("/v1/workspaces/{ws}/wkek-commitment"),
                &act,
                Some(&dev),
                Some(&payload),
            )
            .await;
            assert_no_http_deadlock(st, &body, "double wkek commitment");
            (st, body["error"]["code"].as_str().map(str::to_owned))
        }));
    }

    let mut wins = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        let (st, code) = h.await.unwrap();
        if st == 201 {
            wins += 1;
        } else {
            assert_eq!(st, 409);
            assert_eq!(code.as_deref(), Some("WKEK_COMMITMENT_CONFLICT"));
            conflicts += 1;
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(conflicts, 3);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t2_f7_pg_concurrent_double_root_registration_exactly_one_wins() {
    let pool = connect_live_pg_pool(16).await;
    let server = Arc::new(DualBackendServer::spawn_postgres(pool, false, false).await);
    let alice = Arc::new(provision_http_user(&server, "alice_dbl_rt").await);
    let dev_a = Arc::new(enroll_http_device(&server, &alice, &unique_id("dev_a"), true).await);

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    let base_ts = server.clock.now().timestamp();
    for i in 0..4i64 {
        let srv = server.clone();
        let act = alice.clone();
        let dev = dev_a.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            let rsk = gen_ed25519();
            let s1 = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: act.user_id.clone(),
                    root_generation: 1,
                    roster_seq: 1,
                    prev_hash: [0u8; 32],
                    issued_at: base_ts + i,
                    entries: vec![dev.to_roster_entry(RosterDeviceStatus::Active, None)],
                },
                &rsk,
            )
            .unwrap();
            let payload = json!({
                "signature_algorithm": "ed25519",
                "root_public_key_b64": BASE64_STANDARD.encode(rsk.verifying_key().unwrap().as_bytes()),
                "genesis_statement": http_roster_to_json(&s1),
            });
            b.wait().await;
            let (st, body) = send_http_dpop(
                &srv,
                Method::POST,
                "/v1/identity/root",
                &act,
                Some(&dev),
                Some(&payload),
            )
            .await;
            assert_no_http_deadlock(st, &body, "double root registration");
            (st, body["error"]["code"].as_str().map(str::to_owned))
        }));
    }

    let mut wins = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        let (st, code) = h.await.unwrap();
        if st == 201 {
            wins += 1;
        } else {
            assert_eq!(st, 409);
            assert_eq!(code.as_deref(), Some("ROOT_IDENTITY_ALREADY_EXISTS"));
            conflicts += 1;
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(conflicts, 3);
}

// ===========================================================================
// TIER 3 — Pairwise Cross-Feature Live-PG Tests (3 Tests: T3-07, T3-13, T3-14)
// ===========================================================================

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_07_f6_f7_migration_0012_constraints_and_inmemory_parity() {
    let pool = connect_live_pg_pool(8).await;
    let mig_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _veil_schema_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(mig_cnt >= 12);

    // Run full Pillar 1 & 2 HTTP lifecycle on PG and inspect EVERY row across all 5 tables!
    let pg_srv = DualBackendServer::spawn_postgres(pool.clone(), true, true).await;
    let (ws, alice_uid, dev_g2_id) = run_full_pillar1_and_pillar2_lifecycle(&pg_srv).await;

    let root_row = sqlx::query(
        "SELECT root_generation, current_roster_seq, octet_length(root_signing_pk_ed25519) AS pk_len \
         FROM account_root_identities WHERE user_id = $1",
    )
    .bind(&alice_uid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(root_row.get::<i64, _>("root_generation"), 2);
    assert_eq!(root_row.get::<i64, _>("current_roster_seq"), 1);
    assert_eq!(root_row.get::<i32, _>("pk_len"), 32);

    let roster_cnt: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM device_roster_statements WHERE user_id = $1")
            .bind(&alice_uid)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(roster_cnt, 3); // (1,1), (1,2), (2,1)

    let dev_status: String =
        sqlx::query_scalar("SELECT status FROM device_public_keys WHERE device_id = $1")
            .bind(&dev_g2_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(dev_status, "active");

    let auth_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM workspace_authority_statements WHERE workspace_id = $1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(auth_cnt, 2); // seq 1 self-only genesis + seq 2 adding bob

    let comm_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM workspace_wkek_epoch_commitments WHERE workspace_id = $1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(comm_cnt, 2);

    // Verify Phase-2 ed25519-mldsa65 fails identically (400) on BOTH InMemory and PG HTTP servers!
    let mem_srv = DualBackendServer::spawn_in_memory(false, false).await;
    for srv in [&mem_srv, &pg_srv] {
        let u = provision_http_user(srv, "p2_chk").await;
        let d = enroll_http_device(srv, &u, &unique_id("d_p2"), true).await;
        let rsk = gen_ed25519();
        let s1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: u.user_id.clone(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: srv.clock.now().timestamp(),
                entries: vec![d.to_roster_entry(RosterDeviceStatus::Active, None)],
            },
            &rsk,
        )
        .unwrap();
        let (st, _) = send_http_dpop(
            srv,
            Method::POST,
            "/v1/identity/root",
            &u,
            Some(&d),
            Some(&json!({
                "signature_algorithm": "ed25519-mldsa65",
                "root_public_key_b64": BASE64_STANDARD.encode(rsk.verifying_key().unwrap().as_bytes()),
                "pq_signing_pk_b64": BASE64_STANDARD.encode(vec![0xaa; 1_952]),
                "genesis_statement": http_roster_to_json(&s1),
            })),
        )
        .await;
        assert_eq!(st, 400);
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_13_f11_f7_pg_concurrent_root_reset_vs_enroll_rotate_password_bind() {
    let pool = connect_live_pg_pool(20).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));

    let mut reset_ok_count = 0u32;
    for round in 0..25u32 {
        let now = Utc::now();
        let alice_id = unique_id("t313_a");
        identity
            .create_account(make_store_account(
                &alice_id,
                &format!("{alice_id}@v.t"),
                now,
            ))
            .await
            .unwrap();

        let dev_a1 =
            StressDevice::generate(&alice_id, &unique_id("d1"), DeviceKeyStatus::Active, now);
        let dev_a2 =
            StressDevice::generate(&alice_id, &unique_id("d2"), DeviceKeyStatus::Active, now);
        kv.register_device_key(dev_a1.record.clone()).await.unwrap();
        kv.register_device_key(dev_a2.record.clone()).await.unwrap();

        let rsk = gen_ed25519();
        let (reg_req, _) = make_register_root_req(&alice_id, &rsk, &[&dev_a1, &dev_a2], now);
        kv.register_account_root_identity(reg_req).await.unwrap();

        let limits = SessionCreationLimits {
            max_active_per_user: 10,
            max_retained_per_user: 20,
        };
        let sess1 = make_store_session(&alice_id, Some(dev_a1.record.device_id.as_str()), now);
        let sess2 = make_store_session(&alice_id, Some(dev_a2.record.device_id.as_str()), now);
        let sess_unbound = make_store_session(&alice_id, None, now);
        identity
            .create_session(sess1.clone(), 1, limits)
            .await
            .unwrap();
        identity
            .create_session(sess2.clone(), 1, limits)
            .await
            .unwrap();
        identity
            .create_session(sess_unbound.clone(), 1, limits)
            .await
            .unwrap();

        // Alice in 3 workspaces with active manifests.
        let mut workspaces = Vec::new();
        let mut auth_hashes = Vec::new();
        let mut comm1_hashes = Vec::new();
        for w in 0..3 {
            let ws = unique_id(&format!("t313_ws{w}"));
            let (areq, ah) = make_append_authority_req(
                &ws,
                1,
                [0u8; 32],
                &alice_id,
                &rsk,
                &[(&alice_id, WorkspaceAuthorityRole::Owner, &rsk)],
                now,
            );
            policy
                .append_workspace_authority_statement(areq)
                .await
                .unwrap();
            let wkek = gen_secret_32();
            let sub = make_store_commitment_submission(
                &wkek,
                &ws,
                1,
                [0u8; 32],
                1,
                ah,
                &[&dev_a1, &dev_a2],
                &dev_a1,
                1,
                1,
                now,
            );
            let ch = sub.commitment_hash;
            kv.create_resource_with_envelopes_and_commitment(
                make_store_resource(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &unique_id("b"),
                    &alice_id,
                    now,
                ),
                vec![
                    dev_a1.wrap_envelope(&wkek, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
                    dev_a2.wrap_envelope(&wkek, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
                ],
                Some(sub),
                true,
            )
            .await
            .unwrap();
            workspaces.push(ws);
            auth_hashes.push(ah);
            comm1_hashes.push(ch);
        }

        let barrier = Arc::new(Barrier::new(6));

        // 1. reset_account_root_identity (must succeed or return CONCURRENT_WORKSPACE_CHURN, NEVER 40P01)
        let kv1 = kv.clone();
        let b1 = barrier.clone();
        let uid1 = alice_id.clone();
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            let res = kv1
                .reset_account_root_identity(ResetAccountRootRequest {
                    user_id: UserId::new(&uid1).unwrap(),
                    signature_algorithm: SigningAlgorithm::Ed25519,
                    new_root_signing_pk_ed25519: *gen_ed25519().verifying_key().unwrap().as_bytes(),
                    new_pq_signing_pk: None,
                    now,
                })
                .await;
            assert_no_pg_deadlock(&res, "t3_13 reset_root");
            res.is_ok()
        });

        // 2. register_device_key (dev_a3)
        let kv2 = kv.clone();
        let b2 = barrier.clone();
        let dev_a3 = StressDevice::generate(
            &alice_id,
            &unique_id("d3"),
            DeviceKeyStatus::PendingApproval,
            now,
        );
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            let res = kv2.register_device_key(dev_a3.record).await;
            assert_no_pg_deadlock(&res, "t3_13 register_device");
        });

        // 3. rotate_resource_keys_with_commitment on ws[0]
        let kv3 = kv.clone();
        let b3 = barrier.clone();
        let ws0 = workspaces[0].clone();
        let wkek2 = gen_secret_32();
        let rot_envs = vec![
            dev_a2.wrap_envelope(&wkek2, &ws0, WORKSPACE_MANIFEST_RESOURCE_ID, 2, now),
            dev_a1.wrap_envelope(&wkek2, &ws0, WORKSPACE_MANIFEST_RESOURCE_ID, 2, now),
        ];
        let comm2 = make_store_commitment_submission(
            &wkek2,
            &ws0,
            2,
            comm1_hashes[0],
            1,
            auth_hashes[0],
            &[&dev_a1, &dev_a2],
            &dev_a1,
            1,
            1,
            now,
        );
        let t3 = tokio::spawn(async move {
            b3.wait().await;
            let res = kv3
                .rotate_resource_keys_with_commitment(
                    &WorkspaceId::new(&ws0).unwrap(),
                    &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
                    BlobId::new(unique_id("b2")).unwrap(),
                    2,
                    Some(1),
                    rot_envs,
                    true,
                    Some(comm2),
                    true,
                    now,
                )
                .await;
            assert_no_pg_deadlock(&res, "t3_13 rotate");
        });

        // 4. rotate_password_hash
        let id4 = identity.clone();
        let b4 = barrier.clone();
        let uid4 = UserId::new(&alice_id).unwrap();
        let keep_sid = sess1.session_id;
        let t4 = tokio::spawn(async move {
            b4.wait().await;
            let res = id4
                .rotate_password_hash(PasswordRotation {
                    user_id: uid4,
                    expected_credentials_version: 1,
                    new_password_hash: format!("pw_r{round}"),
                    keep_session_id: keep_sid,
                    step_up_assertion_id: None,
                    now,
                })
                .await;
            assert_no_pg_deadlock(&res, "t3_13 rotate_password");
        });

        // 5. set_account_status (Active -> Suspended)
        let id5 = identity.clone();
        let b5 = barrier.clone();
        let uid5 = UserId::new(&alice_id).unwrap();
        let t5 = tokio::spawn(async move {
            b5.wait().await;
            let res = id5
                .set_account_status(&uid5, AccountStatus::Suspended, now)
                .await;
            assert_no_pg_deadlock(&res, "t3_13 set_status");
        });

        // 6. bind_session_device (sess_unbound -> dev_a1)
        let id6 = identity.clone();
        let b6 = barrier.clone();
        let uid6 = UserId::new(&alice_id).unwrap();
        let did1 = dev_a1.record.device_id.clone();
        let sid_u = sess_unbound.session_id;
        let t6 = tokio::spawn(async move {
            b6.wait().await;
            let res = id6.bind_session_device(sid_u, &uid6, &did1).await;
            assert_no_pg_deadlock(&res, "t3_13 bind_session");
        });

        let reset_ok = t1.await.unwrap();
        t2.await.unwrap();
        t3.await.unwrap();
        t4.await.unwrap();
        t5.await.unwrap();
        t6.await.unwrap();

        if reset_ok {
            reset_ok_count += 1;
            // Post-round SQL invariants: 0 pre-reset active devices, 0 pre-reset unrevoked sessions, 100% affected ws stale!
            let active_pre: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM device_public_keys WHERE device_id IN ($1, $2) AND status != 'revoked'",
            )
            .bind(dev_a1.record.device_id.as_str())
            .bind(dev_a2.record.device_id.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(active_pre, 0, "pre-reset device survived root/reset!");

            let live_sess: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sessions WHERE session_id IN ($1, $2, $3) AND revoked_at IS NULL",
            )
            .bind(sess1.session_id)
            .bind(sess2.session_id)
            .bind(sess_unbound.session_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(live_sess, 0, "pre-reset session survived root/reset!");

            let non_stale: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM opaque_resources \
                 WHERE workspace_id IN ($1, $2, $3) \
                   AND resource_id = $4 \
                   AND wkek_epoch_status != 'stale'",
            )
            .bind(&workspaces[0])
            .bind(&workspaces[1])
            .bind(&workspaces[2])
            .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                non_stale, 0,
                "lost stale-WKEK convergence across 3 workspaces!"
            );
        }
    }
    assert!(
        reset_ok_count > 0,
        "expected at least one root/reset to commit across 25 rounds"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t3_14_f12_f7_pg_and_inmemory_authority_vs_manifest_rotate_race() {
    // Part A: InMemory Lock DAG check (under 15s timeout).
    let inmem_fut = async {
        let (identity, policy, kv) = InMemoryIdentityStore::new_linked_triple(64);
        let identity = Arc::new(identity);
        let policy = Arc::new(policy);
        let kv = Arc::new(kv);
        for _ in 0..5u32 {
            run_authority_vs_rotate_round(&identity, &policy, &kv).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(15), inmem_fut)
        .await
        .expect("InMemory authority vs rotate race timed out");

    // Part B: Live PostgreSQL 16 (10 rounds + SQL post-conditions).
    let pool = connect_live_pg_pool(16).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
    for _ in 0..10u32 {
        let (ws_id, carol_id) = run_authority_vs_rotate_round(&identity, &policy, &kv).await;
        let bad_manifests: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM opaque_resources r \
             JOIN wrapped_key_envelopes e \
               ON e.workspace_id = r.workspace_id \
              AND e.resource_id = r.resource_id \
              AND e.key_version = r.current_key_version \
             WHERE r.workspace_id = $1 \
               AND r.resource_id = $2 \
               AND r.wkek_epoch_status = 'active' \
               AND e.status = 'active' \
               AND e.recipient_user_id = $3 \
               AND NOT EXISTS ( \
                   SELECT 1 FROM workspace_roles wr \
                   WHERE wr.workspace_id = r.workspace_id \
                     AND wr.user_id = $3 \
                     AND wr.resource_id = '' \
               )",
        )
        .bind(&ws_id)
        .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
        .bind(&carol_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(bad_manifests, 0);
    }
}

async fn run_authority_vs_rotate_round<I, P, K>(
    identity: &Arc<I>,
    policy: &Arc<P>,
    kv: &Arc<K>,
) -> (String, String)
where
    I: IdentityStore + 'static,
    P: PolicyStore + 'static,
    K: KeyVaultStore + 'static,
{
    let now = Utc::now();
    let alice_id = unique_id("r14_a");
    let carol_id = unique_id("r14_c");
    let ws_id = unique_id("r14_ws");
    identity
        .create_account(make_store_account(
            &alice_id,
            &format!("{alice_id}@v.t"),
            now,
        ))
        .await
        .unwrap();
    identity
        .create_account(make_store_account(
            &carol_id,
            &format!("{carol_id}@v.t"),
            now,
        ))
        .await
        .unwrap();

    let dev_a = StressDevice::generate(&alice_id, &unique_id("da"), DeviceKeyStatus::Active, now);
    let dev_c = StressDevice::generate(&carol_id, &unique_id("dc"), DeviceKeyStatus::Active, now);
    kv.register_device_key(dev_a.record.clone()).await.unwrap();
    kv.register_device_key(dev_c.record.clone()).await.unwrap();

    let rsk_a = gen_ed25519();
    let rsk_c = gen_ed25519();
    let (reg_a, _) = make_register_root_req(&alice_id, &rsk_a, &[&dev_a], now);
    kv.register_account_root_identity(reg_a).await.unwrap();
    let (reg_c, _) = make_register_root_req(&carol_id, &rsk_c, &[&dev_c], now);
    kv.register_account_root_identity(reg_c).await.unwrap();

    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: WorkspaceId::new(&ws_id).unwrap(),
            resource_id: None,
            user_id: UserId::new(&alice_id).unwrap(),
            role: WorkspaceRole::Owner,
            granted_by: UserId::new(&alice_id).unwrap(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let (a1_req, ah1) = make_append_authority_req(
        &ws_id,
        1,
        [0u8; 32],
        &alice_id,
        &rsk_a,
        &[
            (&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&carol_id, WorkspaceAuthorityRole::Editor, &rsk_c),
        ],
        now,
    );
    policy
        .append_workspace_authority_statement(a1_req)
        .await
        .unwrap();

    let wkek1 = gen_secret_32();
    let c1 = make_store_commitment_submission(
        &wkek1,
        &ws_id,
        1,
        [0u8; 32],
        1,
        ah1,
        &[&dev_a, &dev_c],
        &dev_a,
        1,
        1,
        now,
    );
    let ch1 = c1.commitment_hash;
    kv.create_resource_with_envelopes_and_commitment(
        make_store_resource(
            &ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &unique_id("b1"),
            &alice_id,
            now,
        ),
        vec![
            dev_a.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
            dev_c.wrap_envelope(&wkek1, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now),
        ],
        Some(c1),
        true,
    )
    .await
    .unwrap();

    let barrier = Arc::new(Barrier::new(3));
    // Two competing authority_seq=2 statements removing Carol (distinct issued_at) + racing manifest rotate.
    let (a2_one, _) = make_append_authority_req(
        &ws_id,
        2,
        ah1,
        &alice_id,
        &rsk_a,
        &[(&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
        now,
    );
    let (a2_two, _) = make_append_authority_req(
        &ws_id,
        2,
        ah1,
        &alice_id,
        &rsk_a,
        &[(&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
        now + TimeDelta::seconds(1),
    );

    let p1 = policy.clone();
    let b1 = barrier.clone();
    let t1 = tokio::spawn(async move {
        b1.wait().await;
        let res = p1.append_workspace_authority_statement(a2_one).await;
        assert_no_pg_deadlock(&res, "r14 auth2 #1");
        res
    });

    let p2 = policy.clone();
    let b2 = barrier.clone();
    let t2 = tokio::spawn(async move {
        b2.wait().await;
        let res = p2.append_workspace_authority_statement(a2_two).await;
        assert_no_pg_deadlock(&res, "r14 auth2 #2");
        res
    });

    let kv3 = kv.clone();
    let b3 = barrier.clone();
    let ws3 = WorkspaceId::new(&ws_id).unwrap();
    let res3 = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let wkek2 = gen_secret_32();
    let envs = vec![
        dev_a.wrap_envelope(&wkek2, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, now),
        dev_c.wrap_envelope(&wkek2, &ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, now),
    ];
    let comm2 = make_store_commitment_submission(
        &wkek2,
        &ws_id,
        2,
        ch1,
        1,
        ah1,
        &[&dev_a, &dev_c],
        &dev_a,
        1,
        1,
        now,
    );
    let t3 = tokio::spawn(async move {
        b3.wait().await;
        let res = kv3
            .rotate_resource_keys_with_commitment(
                &ws3,
                &res3,
                BlobId::new(unique_id("b2")).unwrap(),
                2,
                Some(1),
                envs,
                true,
                Some(comm2),
                true,
                now,
            )
            .await;
        assert_no_pg_deadlock(&res, "r14 rotate");
    });

    let r1 = t1.await.unwrap();
    let r2 = t2.await.unwrap();
    t3.await.unwrap();

    // Exactly ONE authority_seq=2 wins, competitor gets Conflict!
    let wins = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    assert_eq!(wins, 1, "expected exactly 1 authority_seq=2 winner");
    let loser = if let Err(err) = r1 {
        err
    } else {
        r2.unwrap_err()
    };
    assert!(
        matches!(
            loser,
            ServerError::Conflict {
                code: "AUTHORITY_SEQUENCE_CONFLICT",
                ..
            }
        ),
        "expected AUTHORITY_SEQUENCE_CONFLICT, got: {loser}"
    );

    (ws_id, carol_id)
}

// ===========================================================================
// TIER 4 — Flagship 24-Task × 30-Round Live-PG 40P01 Stress Workload (T4-01)
// ===========================================================================

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t4_01_pg_live_docker_40p01_lock_hierarchy_and_toctou_concurrency_stress() {
    let pool = connect_live_pg_pool(32).await;
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::with_max_devices_per_user(
        pool.clone(),
        64,
    ));

    let mut bob_reset_wins = 0u32;
    let mut dave_reset_wins = 0u32;

    for round in 0..30u32 {
        let now = Utc::now();
        let alice_id = unique_id("t4_a");
        let bob_id = unique_id("t4_b");
        let carol_id = unique_id("t4_c");
        let dave_id = unique_id("t4_d");

        for uid in [&alice_id, &bob_id, &carol_id, &dave_id] {
            identity
                .create_account(make_store_account(uid, &format!("{uid}@v.t"), now))
                .await
                .unwrap();
        }

        // 2-3 devices per user.
        let dev_a1 =
            StressDevice::generate(&alice_id, &unique_id("da1"), DeviceKeyStatus::Active, now);
        let dev_a2 =
            StressDevice::generate(&alice_id, &unique_id("da2"), DeviceKeyStatus::Active, now);
        let dev_b1 =
            StressDevice::generate(&bob_id, &unique_id("db1"), DeviceKeyStatus::Active, now);
        let dev_b2 =
            StressDevice::generate(&bob_id, &unique_id("db2"), DeviceKeyStatus::Active, now);
        let dev_c1 =
            StressDevice::generate(&carol_id, &unique_id("dc1"), DeviceKeyStatus::Active, now);
        let dev_c2 =
            StressDevice::generate(&carol_id, &unique_id("dc2"), DeviceKeyStatus::Active, now);
        let dev_d1 =
            StressDevice::generate(&dave_id, &unique_id("dd1"), DeviceKeyStatus::Active, now);
        let dev_d2 =
            StressDevice::generate(&dave_id, &unique_id("dd2"), DeviceKeyStatus::Active, now);

        for d in [
            &dev_a1, &dev_a2, &dev_b1, &dev_b2, &dev_c1, &dev_c2, &dev_d1, &dev_d2,
        ] {
            kv.register_device_key(d.record.clone()).await.unwrap();
        }

        let rsk_a = gen_ed25519();
        let rsk_b = gen_ed25519();
        let rsk_c = gen_ed25519();
        let rsk_d = gen_ed25519();

        let (reg_a, ha1) = make_register_root_req(&alice_id, &rsk_a, &[&dev_a1, &dev_a2], now);
        kv.register_account_root_identity(reg_a).await.unwrap();
        let (reg_b, _) = make_register_root_req(&bob_id, &rsk_b, &[&dev_b1, &dev_b2], now);
        kv.register_account_root_identity(reg_b).await.unwrap();
        let (reg_c, hc1) = make_register_root_req(&carol_id, &rsk_c, &[&dev_c1, &dev_c2], now);
        kv.register_account_root_identity(reg_c).await.unwrap();
        let (reg_d, _) = make_register_root_req(&dave_id, &rsk_d, &[&dev_d1, &dev_d2], now);
        kv.register_account_root_identity(reg_d).await.unwrap();

        // Pending device for Alice activation race.
        let dev_a3_p = StressDevice::generate(
            &alice_id,
            &unique_id("da3p"),
            DeviceKeyStatus::PendingApproval,
            now,
        );
        kv.register_device_key(dev_a3_p.record.clone())
            .await
            .unwrap();

        // Active sessions for every user + unbound sessions for bind_session_device races.
        let limits = SessionCreationLimits {
            max_active_per_user: 10,
            max_retained_per_user: 20,
        };
        let sess_a1 = make_store_session(&alice_id, Some(dev_a1.record.device_id.as_str()), now);
        let sess_b1 = make_store_session(&bob_id, Some(dev_b1.record.device_id.as_str()), now);
        let sess_c1 = make_store_session(&carol_id, Some(dev_c1.record.device_id.as_str()), now);
        let sess_d1 = make_store_session(&dave_id, Some(dev_d1.record.device_id.as_str()), now);
        let sess_a_unb = make_store_session(&alice_id, None, now);
        let sess_b_unb = make_store_session(&bob_id, None, now);
        for s in [
            &sess_a1,
            &sess_b1,
            &sess_c1,
            &sess_d1,
            &sess_a_unb,
            &sess_b_unb,
        ] {
            identity.create_session(s.clone(), 1, limits).await.unwrap();
        }

        // 4 shared workspaces (ws_1..ws_4) with genesis authority + manifest + WKEK commitment + doc.
        let mut ws_ids = Vec::with_capacity(4);
        let mut auth_hashes = Vec::with_capacity(4);
        let mut comm_hashes = Vec::with_capacity(4);
        let mut wkeks = Vec::with_capacity(4);
        let mut doc_ids = Vec::with_capacity(4);

        for w in 0..4 {
            let ws = unique_id(&format!("t4_ws{w}"));
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: WorkspaceId::new(&ws).unwrap(),
                    resource_id: None,
                    user_id: UserId::new(&alice_id).unwrap(),
                    role: WorkspaceRole::Owner,
                    granted_by: UserId::new(&alice_id).unwrap(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
            let (areq, ah) = make_append_authority_req(
                &ws,
                1,
                [0u8; 32],
                &alice_id,
                &rsk_a,
                &[
                    (&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a),
                    (&bob_id, WorkspaceAuthorityRole::Admin, &rsk_b),
                    (&carol_id, WorkspaceAuthorityRole::Editor, &rsk_c),
                    (&dave_id, WorkspaceAuthorityRole::Viewer, &rsk_d),
                ],
                now,
            );
            policy
                .append_workspace_authority_statement(areq)
                .await
                .unwrap();

            let wkek = gen_secret_32();
            let all_devs = [
                &dev_a1, &dev_a2, &dev_b1, &dev_b2, &dev_c1, &dev_c2, &dev_d1, &dev_d2,
            ];
            let sub = make_store_commitment_submission(
                &wkek, &ws, 1, [0u8; 32], 1, ah, &all_devs, &dev_a1, 1, 1, now,
            );
            let ch = sub.commitment_hash;
            let envs: Vec<WrappedKeyEnvelopeRecord> = all_devs
                .iter()
                .map(|d| d.wrap_envelope(&wkek, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now))
                .collect();
            kv.create_resource_with_envelopes_and_commitment(
                make_store_resource(
                    &ws,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &unique_id("bm1"),
                    &alice_id,
                    now,
                ),
                envs,
                Some(sub),
                true,
            )
            .await
            .unwrap();

            let doc_id = unique_id("res_doc");
            let dek = gen_secret_32();
            kv.create_resource_with_envelopes_and_commitment(
                make_store_resource(&ws, &doc_id, &unique_id("bd1"), &alice_id, now),
                vec![dev_a1.wrap_envelope(&dek, &ws, &doc_id, 1, now)],
                None,
                false,
            )
            .await
            .unwrap();

            ws_ids.push(ws);
            auth_hashes.push(ah);
            comm_hashes.push(ch);
            wkeks.push(wkek);
            doc_ids.push(doc_id);
        }

        // Launch 24 Barrier-synchronized concurrent tasks spanning the ENTIRE L1..L5 lock hierarchy!
        let barrier = Arc::new(Barrier::new(24));
        let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::with_capacity(24);
        let bob_reset_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dave_reset_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Tasks 1-2: reset_account_root_identity (Bob & Dave).
        for (uid, flag, label) in [
            (bob_id.clone(), bob_reset_flag.clone(), "reset_bob"),
            (dave_id.clone(), dave_reset_flag.clone(), "reset_dave"),
        ] {
            let kv = kv.clone();
            let b = barrier.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .reset_account_root_identity(ResetAccountRootRequest {
                        user_id: UserId::new(&uid).unwrap(),
                        signature_algorithm: SigningAlgorithm::Ed25519,
                        new_root_signing_pk_ed25519: *gen_ed25519()
                            .verifying_key()
                            .unwrap()
                            .as_bytes(),
                        new_pq_signing_pk: None,
                        now,
                    })
                    .await;
                assert_no_pg_deadlock(&res, label);
                if res.is_ok() {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }));
        }

        // Tasks 3-4: revoking append_device_roster_statement (Alice revokes dev_a2; Carol revokes dev_c2).
        for (uid, h_prev, keep, rev, rsk_ref, label) in [
            (&alice_id, ha1, &dev_a1, &dev_a2, &rsk_a, "roster_rev_alice"),
            (&carol_id, hc1, &dev_c1, &dev_c2, &rsk_c, "roster_rev_carol"),
        ] {
            let kv = kv.clone();
            let b = barrier.clone();
            let mut ents = vec![
                keep.roster_entry(RosterDeviceStatus::Active, None),
                rev.roster_entry(RosterDeviceStatus::Revoked, Some(now.timestamp())),
            ];
            ents.sort_by(|x, y| x.device_id.as_bytes().cmp(y.device_id.as_bytes()));
            let st = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: uid.clone(),
                    root_generation: 1,
                    roster_seq: 2,
                    prev_hash: h_prev,
                    issued_at: now.timestamp(),
                    entries: ents,
                },
                rsk_ref,
            )
            .unwrap();
            let req = AppendDeviceRosterRequest {
                user_id: UserId::new(uid).unwrap(),
                caller_device_id: keep.record.device_id.clone(),
                pending_recovery: None,
                canonical_payload: encode_device_roster_transcript(&st).unwrap(),
                statement_hash: hash_device_roster_statement(&st).unwrap(),
                statement: st,
                now,
            };
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv.append_device_roster_statement(req).await;
                assert_no_pg_deadlock(&res, label);
            }));
        }

        // Task 5: activating append_device_roster_statement (Alice activates dev_a3_p, competing with Task 3!).
        {
            let kv = kv.clone();
            let b = barrier.clone();
            let mut ents = vec![
                dev_a1.roster_entry(RosterDeviceStatus::Active, None),
                dev_a2.roster_entry(RosterDeviceStatus::Active, None),
                dev_a3_p.roster_entry(RosterDeviceStatus::Active, None),
            ];
            ents.sort_by(|x, y| x.device_id.as_bytes().cmp(y.device_id.as_bytes()));
            let st = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: alice_id.clone(),
                    root_generation: 1,
                    roster_seq: 2,
                    prev_hash: ha1,
                    issued_at: now.timestamp() + 1,
                    entries: ents,
                },
                &rsk_a,
            )
            .unwrap();
            let req = AppendDeviceRosterRequest {
                user_id: UserId::new(&alice_id).unwrap(),
                caller_device_id: dev_a1.record.device_id.clone(),
                pending_recovery: None,
                canonical_payload: encode_device_roster_transcript(&st).unwrap(),
                statement_hash: hash_device_roster_statement(&st).unwrap(),
                statement: st,
                now,
            };
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv.append_device_roster_statement(req).await;
                assert_no_pg_deadlock(&res, "roster_act_alice");
            }));
        }

        // Tasks 6-11: 2 competing authority_seq=2 statements per workspace across ws_0..ws_2 (6 tasks).
        for w in 0..3 {
            for variant in 0..2i64 {
                let pol = policy.clone();
                let b = barrier.clone();
                let (req, _) = make_append_authority_req(
                    &ws_ids[w],
                    2,
                    auth_hashes[w],
                    &alice_id,
                    &rsk_a,
                    &[
                        (&alice_id, WorkspaceAuthorityRole::Owner, &rsk_a),
                        (&bob_id, WorkspaceAuthorityRole::Admin, &rsk_b),
                        (&carol_id, WorkspaceAuthorityRole::Editor, &rsk_c),
                    ],
                    now + TimeDelta::seconds(variant),
                );
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    let res = pol.append_workspace_authority_statement(req).await;
                    assert_no_pg_deadlock(&res, "competing authority seq2");
                }));
            }
        }

        // Tasks 12-15: rotate_resource_keys_with_commitment across ws_0..ws_3 (intentionally reversed envelope order!).
        for w in 0..4 {
            let kv = kv.clone();
            let b = barrier.clone();
            let ws = ws_ids[w].clone();
            let wkek2 = gen_secret_32();
            let rev_devs = [
                &dev_d2, &dev_d1, &dev_c2, &dev_c1, &dev_b2, &dev_b1, &dev_a2, &dev_a1,
            ];
            let envs: Vec<WrappedKeyEnvelopeRecord> = rev_devs
                .iter()
                .map(|d| d.wrap_envelope(&wkek2, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, now))
                .collect();
            let sub = make_store_commitment_submission(
                &wkek2,
                &ws,
                2,
                comm_hashes[w],
                1,
                auth_hashes[w],
                &rev_devs,
                &dev_a1,
                1,
                1,
                now,
            );
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .rotate_resource_keys_with_commitment(
                        &WorkspaceId::new(&ws).unwrap(),
                        &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
                        BlobId::new(unique_id("bm2")).unwrap(),
                        2,
                        Some(1),
                        envs,
                        true,
                        Some(sub),
                        true,
                        now,
                    )
                    .await;
                assert_no_pg_deadlock(&res, "rotate_manifest_reversed");
            }));
        }

        // Task 16: standalone store_wkek_epoch_commitment race on ws_3.
        {
            let kv = kv.clone();
            let b = barrier.clone();
            let ws = ws_ids[3].clone();
            let all_devs = [
                &dev_a1, &dev_a2, &dev_b1, &dev_b2, &dev_c1, &dev_c2, &dev_d1, &dev_d2,
            ];
            let sub = make_store_commitment_submission(
                &wkeks[3],
                &ws,
                1,
                [0u8; 32],
                1,
                auth_hashes[3],
                &all_devs,
                &dev_a1,
                1,
                1,
                now,
            );
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .store_wkek_epoch_commitment(&WorkspaceId::new(&ws).unwrap(), sub)
                    .await;
                assert_no_pg_deadlock(&res, "store_wkek_commitment");
            }));
        }

        // Task 17: register_device_key racing Bob's root/reset!
        {
            let kv = kv.clone();
            let b = barrier.clone();
            let dev_b_race = StressDevice::generate(
                &bob_id,
                &unique_id("db_race"),
                DeviceKeyStatus::PendingApproval,
                now,
            );
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv.register_device_key(dev_b_race.record).await;
                assert_no_pg_deadlock(&res, "register_device_racing_reset");
            }));
        }

        // Task 18: manifest share (store_wrapped_envelopes_batch on ws_0 manifest).
        {
            let kv = kv.clone();
            let b = barrier.clone();
            let ws = ws_ids[0].clone();
            let env = dev_c1.wrap_envelope(&wkeks[0], &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, now);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .store_wrapped_envelopes_batch(
                        &WorkspaceId::new(&ws).unwrap(),
                        &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
                        vec![env],
                        true,
                    )
                    .await;
                assert_no_pg_deadlock(&res, "manifest_share");
            }));
        }

        // Task 19: non-manifest doc share (store_wrapped_envelopes_batch on ws_1 doc).
        {
            let kv = kv.clone();
            let b = barrier.clone();
            let ws = ws_ids[1].clone();
            let doc = doc_ids[1].clone();
            let env = dev_b1.wrap_envelope(&gen_secret_32(), &ws, &doc, 1, now);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .store_wrapped_envelopes_batch(
                        &WorkspaceId::new(&ws).unwrap(),
                        &ResourceId::new(&doc).unwrap(),
                        vec![env],
                        true,
                    )
                    .await;
                assert_no_pg_deadlock(&res, "doc_share");
            }));
        }

        // Task 20: revoke_device_key (dev_c2).
        {
            let kv = kv.clone();
            let b = barrier.clone();
            let did = dev_c2.record.device_id.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv.revoke_device_key(&did, now).await;
                assert_no_pg_deadlock(&res, "revoke_device_c2");
            }));
        }

        // Task 21: revoke_account_and_all_keys (Dave).
        {
            let kv = kv.clone();
            let b = barrier.clone();
            let uid = UserId::new(&dave_id).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv.revoke_account_and_all_keys(&uid, now).await;
                assert_no_pg_deadlock(&res, "revoke_account_dave");
            }));
        }

        // Task 22: rotate_password_hash (Alice).
        {
            let id = identity.clone();
            let b = barrier.clone();
            let uid = UserId::new(&alice_id).unwrap();
            let keep_sid = sess_a1.session_id;
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id
                    .rotate_password_hash(PasswordRotation {
                        user_id: uid,
                        expected_credentials_version: 1,
                        new_password_hash: format!("t4_pw_r{round}"),
                        keep_session_id: keep_sid,
                        step_up_assertion_id: None,
                        now,
                    })
                    .await;
                assert_no_pg_deadlock(&res, "rotate_password_alice");
            }));
        }

        // Task 23: set_account_status (Carol -> Suspended).
        {
            let id = identity.clone();
            let b = barrier.clone();
            let uid = UserId::new(&carol_id).unwrap();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id
                    .set_account_status(&uid, AccountStatus::Suspended, now)
                    .await;
                assert_no_pg_deadlock(&res, "set_status_carol");
            }));
        }

        // Task 24: bind_session_device (sess_b_unb -> dev_b1, racing Bob's root/reset!).
        {
            let id = identity.clone();
            let b = barrier.clone();
            let uid = UserId::new(&bob_id).unwrap();
            let did = dev_b1.record.device_id.clone();
            let sid = sess_b_unb.session_id;
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id.bind_session_device(sid, &uid, &did).await;
                assert_no_pg_deadlock(&res, "bind_session_bob");
            }));
        }

        assert_eq!(handles.len(), 24);
        for h in handles {
            h.await.expect("stress task panicked");
        }

        // Per-round direct SQL post-condition invariants!
        let bad_sessions: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions s \
             JOIN device_public_keys d ON d.device_id = s.device_id \
             WHERE s.user_id IN ($1, $2, $3, $4) \
               AND s.revoked_at IS NULL \
               AND d.status = 'revoked'",
        )
        .bind(&alice_id)
        .bind(&bob_id)
        .bind(&carol_id)
        .bind(&dave_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            bad_sessions, 0,
            "round {round}: active session bound to revoked device!"
        );

        let bad_manifests: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM opaque_resources r \
             JOIN wrapped_key_envelopes e \
               ON e.workspace_id = r.workspace_id \
              AND e.resource_id = r.resource_id \
              AND e.key_version = r.current_key_version \
             JOIN device_public_keys d ON d.device_id = e.recipient_device_id \
             WHERE r.workspace_id IN ($1, $2, $3, $4) \
               AND r.resource_id = $5 \
               AND r.wkek_epoch_status = 'active' \
               AND e.status = 'active' \
               AND d.status = 'revoked'",
        )
        .bind(&ws_ids[0])
        .bind(&ws_ids[1])
        .bind(&ws_ids[2])
        .bind(&ws_ids[3])
        .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            bad_manifests, 0,
            "round {round}: active manifest has active envelope for revoked device!"
        );

        let bob_reset_ok = bob_reset_flag.load(std::sync::atomic::Ordering::SeqCst);
        let dave_reset_ok = dave_reset_flag.load(std::sync::atomic::Ordering::SeqCst);
        if bob_reset_ok {
            bob_reset_wins += 1;
            let surviving_bob_devs: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM device_public_keys WHERE device_id IN ($1, $2) AND status != 'revoked'",
            )
            .bind(dev_b1.record.device_id.as_str())
            .bind(dev_b2.record.device_id.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                surviving_bob_devs, 0,
                "round {round}: Bob pre-reset device survived!"
            );

            let surviving_bob_sess: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sessions WHERE session_id IN ($1, $2) AND revoked_at IS NULL",
            )
            .bind(sess_b1.session_id)
            .bind(sess_b_unb.session_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                surviving_bob_sess, 0,
                "round {round}: Bob pre-reset session survived!"
            );
        }

        if dave_reset_ok {
            dave_reset_wins += 1;
            let surviving_dave_devs: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM device_public_keys WHERE device_id IN ($1, $2) AND status != 'revoked'",
            )
            .bind(dev_d1.record.device_id.as_str())
            .bind(dev_d2.record.device_id.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                surviving_dave_devs, 0,
                "round {round}: Dave pre-reset device survived!"
            );
        }

        if bob_reset_ok || dave_reset_ok {
            let non_stale: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM opaque_resources \
                 WHERE workspace_id IN ($1, $2, $3, $4) \
                   AND resource_id = $5 \
                   AND wkek_epoch_status != 'stale'",
            )
            .bind(&ws_ids[0])
            .bind(&ws_ids[1])
            .bind(&ws_ids[2])
            .bind(&ws_ids[3])
            .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                non_stale, 0,
                "round {round}: lost stale-WKEK convergence across ws_ids[0..4] after root/reset!"
            );
        }

        // Strict sequence monotonicity check across device_roster_statements, workspace_authority_statements, and workspace_wkek_epoch_commitments.
        for uid in [&alice_id, &bob_id, &carol_id, &dave_id] {
            let seqs: Vec<(i64, i64)> = sqlx::query_as(
                "SELECT root_generation, roster_seq FROM device_roster_statements \
                 WHERE user_id = $1 ORDER BY root_generation ASC, roster_seq ASC",
            )
            .bind(uid)
            .fetch_all(&pool)
            .await
            .unwrap();
            let mut prev_gen = 0i64;
            let mut prev_seq = 0i64;
            for (g, s) in seqs {
                if g == prev_gen {
                    assert_eq!(s, prev_seq + 1, "round {round}: roster_seq gap for {uid}");
                } else {
                    assert!(g > prev_gen);
                    assert_eq!(s, 1);
                }
                prev_gen = g;
                prev_seq = s;
            }
        }
        for ws in &ws_ids {
            let aseqs: Vec<i64> = sqlx::query_scalar(
                "SELECT authority_seq FROM workspace_authority_statements WHERE workspace_id = $1 ORDER BY authority_seq ASC",
            )
            .bind(ws)
            .fetch_all(&pool)
            .await
            .unwrap();
            for (i, s) in aseqs.iter().enumerate() {
                assert_eq!(
                    *s,
                    i64::try_from(i + 1).unwrap(),
                    "round {round}: authority_seq gap on {ws}"
                );
            }

            let wk_vers: Vec<i32> = sqlx::query_scalar(
                "SELECT wk_version FROM workspace_wkek_epoch_commitments WHERE workspace_id = $1 ORDER BY wk_version ASC",
            )
            .bind(ws)
            .fetch_all(&pool)
            .await
            .unwrap();
            for (i, v) in wk_vers.iter().enumerate() {
                assert_eq!(
                    *v,
                    i32::try_from(i + 1).unwrap(),
                    "round {round}: wk_version gap on {ws}"
                );
            }
        }
    }

    assert!(
        bob_reset_wins > 0 && dave_reset_wins > 0,
        "expected both Bob ({bob_reset_wins}) and Dave ({dave_reset_wins}) root resets to commit across 30 rounds"
    );
}
