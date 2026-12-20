//! Comprehensive `InMemory` HTTP, direct store, and live PostgreSQL 16 integration &
//! concurrency tests for GitHub Issue #194 (Zero-Knowledge Advisory Document Edit Leases).
//!
//! Non-ignored tests run on every `cargo test --locked -p veil-server`; live PostgreSQL 16
//! tests are gated with `#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]`.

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
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use veil_core::crypto::{
    ClientKeyPair, DeviceRosterEntry, Ed25519SigningKey, HybridClientKeyPair, MemoryLockPolicy,
    RosterDeviceStatus, RosterKemAlgorithm, SigningAlgorithm, UnsignedDeviceRosterStatement,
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

use veil_server::auth::{AccountRole, AccountStatus};
use veil_server::capability::ExchangeSessionManager;
use veil_server::config::{Argon2Config, DEFAULT_MAX_DEVICES_PER_USER, ServerConfig};
use veil_server::dpop::{DpopNonceStore, InMemoryDpopNonceStore};
use veil_server::error::ServerError;
use veil_server::http::{AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router};
use veil_server::keys::{
    DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture,
    HardwareIsolationPosture, OpaqueResourceRecord, WkekEpochStatus,
};
use veil_server::policy::{WorkspaceRole, WorkspaceRoleAssignment};
use veil_server::secret::SecretString;
use veil_server::signed_rosters::{
    AppendDeviceRosterRequest, AppendWorkspaceAuthorityRequest, RegisterAccountRootRequest,
    ResetAccountRootRequest,
};
use veil_server::store::{
    AccountRecord, AcquireEditLeaseResult, AtomicRoleAssignmentRequest,
    AtomicRoleRevocationRequest, AuditStore, Clock, DocumentEditLeaseRecord, IdentityStore,
    InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    KeyVaultStore, PasswordRotation, PolicyStore, PostgresIdentityStore, PostgresKeyVaultStore,
    PostgresPolicyStore, SessionCreationLimits, SessionRecord, StepUpRecord, TestClock,
};

const TEST_BOOTSTRAP_TOKEN: &str = "bootstrap_edit_leases_194_secret_0123456789abcdef";

const TEST_SESSION_LIMITS: SessionCreationLimits = SessionCreationLimits {
    max_active_per_user: 16,
    max_retained_per_user: 64,
};

// ---------------------------------------------------------------------------
// Shared HTTP & Store Test Helpers
// ---------------------------------------------------------------------------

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

struct EnrolledDevice {
    device_id: String,
    ed25519_sk: Ed25519SigningKey,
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
        let u = Uuid::new_v4();
        nonce[..16].copy_from_slice(u.as_bytes());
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

struct TestActor {
    user_id: String,
    access_token: String,
    refresh_token: String,
    step_up_token: String,
    totp_secret: String,
    device: EnrolledDevice,
}

struct EditLeaseTestServer {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    identity_store: Arc<InMemoryIdentityStore>,
    policy_store: Arc<InMemoryPolicyStore>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    audit_store: Arc<InMemoryAuditStore>,
    _handle: tokio::task::JoinHandle<()>,
}

impl EditLeaseTestServer {
    async fn spawn(require_device_pop: bool, edit_lease_rate_limit_max: u32) -> Self {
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
            "VEIL_EDIT_LEASE_RATE_LIMIT_WINDOW_SECS" => Some("60".to_owned()),
            _ => None,
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.auth_rate_limit_max_requests = 500;

        let clock = Arc::new(TestClock::new(
            Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap(),
        ));
        let (identity_store, policy_store, key_vault) =
            InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
        let identity_store = Arc::new(identity_store);
        let policy_store = Arc::new(policy_store);
        let key_vault = Arc::new(key_vault);
        let audit_store = Arc::new(InMemoryAuditStore::new());
        let exchange_sessions = Arc::new(ExchangeSessionManager::new());
        let dpop_nonces = Arc::new(InMemoryDpopNonceStore::new());

        let state = AppState::with_all_stores_and_dpop(
            Arc::new(config),
            Arc::clone(&identity_store) as Arc<dyn IdentityStore>,
            Arc::clone(&policy_store) as Arc<dyn PolicyStore>,
            Arc::clone(&key_vault) as Arc<dyn KeyVaultStore>,
            Arc::clone(&audit_store) as Arc<dyn AuditStore>,
            exchange_sessions,
            dpop_nonces as Arc<dyn DpopNonceStore>,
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
            policy_store,
            key_vault,
            audit_store,
            _handle: handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn provision_actor(
        &self,
        username: &str,
        password: &str,
        bootstrap_admin: bool,
        device_id: &str,
    ) -> TestActor {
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
            user_id,
            access_token,
            refresh_token,
            step_up_token,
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
        let x25519_pk = kp.public_key().as_bytes();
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
            .bearer_auth(access_token)
            .header(STEP_UP_HEADER, step_up_token)
            .json(&json!({
                "device_id": device_id,
                "label": format!("device-{device_id}"),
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
            ed25519_sk,
        }
    }

    async fn login_actor_fresh_session(
        &self,
        username: &str,
        password: &str,
        totp_secret: &str,
    ) -> (String, String, String) {
        let login_resp = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login_json: Value = login_resp.json().await.unwrap();
        let access_token = login_json["access_token"].as_str().unwrap().to_owned();
        let refresh_token = login_json["refresh_token"].as_str().unwrap().to_owned();

        self.clock.advance_secs(31);
        let code = totp_code_at(totp_secret, self.clock.now());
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
        (access_token, refresh_token, step_up_token)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dpop_request(
        &self,
        method: Method,
        path_and_query: &str,
        access_token: &str,
        device: &EnrolledDevice,
        step_up_token: Option<&str>,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> (StatusCode, Value, reqwest::header::HeaderMap) {
        let dpop = device.sign_dpop(
            method.as_str(),
            path_and_query,
            access_token,
            step_up_token,
            &body,
            self.clock.now(),
        );
        let mut req = self
            .client
            .request(method, self.url(path_and_query))
            .bearer_auth(access_token)
            .header(DEVICE_ID_HEADER, &device.device_id)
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

    async fn seed_resource(&self, workspace_id: &str, resource_id: &str) {
        let now = self.clock.now();
        self.key_vault
            .create_opaque_resource(make_store_resource(
                workspace_id,
                resource_id,
                "usr_seed",
                now,
            ))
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
}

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

struct StoreTestDevice {
    record: DevicePublicKeyRecord,
}

impl StoreTestDevice {
    fn generate(user_id: &str, device_id: &str, now: DateTime<Utc>) -> Self {
        let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let dsk = gen_ed25519();
        let dpk = ed25519_pk_bytes(&dsk);
        let record = DevicePublicKeyRecord {
            device_id: DeviceId::new(device_id).unwrap(),
            user_id: UserId::new(user_id).unwrap(),
            public_key_x25519: *kem.public_key().x25519.as_bytes(),
            public_key_mlkem768: Some(kem.public_key().ml_kem_768.as_bytes().to_vec()),
            public_key_ed25519: Some(dpk),
            algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: Some(format!("dev-{device_id}")),
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        };
        Self { record }
    }

    fn roster_entry(
        &self,
        status: RosterDeviceStatus,
        revoked_at: Option<i64>,
    ) -> DeviceRosterEntry {
        let kem_algorithm = match self.record.algorithm {
            DevicePublicKeyAlgorithm::X25519 => RosterKemAlgorithm::X25519,
            DevicePublicKeyAlgorithm::X25519MlKem768 => RosterKemAlgorithm::X25519MlKem768,
        };
        DeviceRosterEntry {
            device_id: self.record.device_id.as_str().to_owned(),
            status,
            kem_algorithm,
            public_key_x25519: self.record.public_key_x25519,
            public_key_mlkem: self.record.public_key_mlkem768.clone().unwrap_or_default(),
            device_signing_pk: self.record.public_key_ed25519.unwrap(),
            enrolled_at: self.record.enrolled_at.timestamp(),
            revoked_at,
        }
    }
}

fn make_store_resource(
    workspace_id: &str,
    resource_id: &str,
    created_by: &str,
    now: DateTime<Utc>,
) -> OpaqueResourceRecord {
    OpaqueResourceRecord {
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
        created_by: UserId::new(created_by).unwrap(),
        created_at: now,
        updated_at: now,
    }
}

fn make_store_session(user_id: &str, device_id: Option<&str>, now: DateTime<Utc>) -> SessionRecord {
    let sid = Uuid::new_v4();
    SessionRecord {
        session_id: sid,
        user_id: UserId::new(user_id).unwrap(),
        access_token_hash: sha256_digest(format!("acc_{sid}").as_bytes()),
        refresh_token_hash: sha256_digest(format!("ref_{sid}").as_bytes()),
        access_expires_at: now + TimeDelta::hours(1),
        refresh_expires_at: now + TimeDelta::days(7),
        created_at: now,
        revoked_at: None,
        last_refreshed_at: None,
        device_id: device_id.map(|d| DeviceId::new(d).unwrap()),
    }
}

fn make_store_step_up(
    user_id: &str,
    session_id: Uuid,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
) -> StepUpRecord {
    let assertion_id = Uuid::new_v4();
    StepUpRecord {
        assertion_id,
        session_id,
        user_id: UserId::new(user_id).unwrap(),
        token_hash: sha256_digest(format!("su_{assertion_id}").as_bytes()),
        verified_time_step: issued_at.timestamp() / 30,
        issued_at,
        expires_at,
        revoked_at,
    }
}

fn make_register_root_req(
    user_id: &str,
    rsk: &Ed25519SigningKey,
    devices: &[&StoreTestDevice],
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
    caller_device_id: &DeviceId,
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
        caller_device_id: caller_device_id.clone(),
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

// ===========================================================================
// PART A: InMemory HTTP & Store Integration Tests
// ===========================================================================

#[tokio::test]
async fn edit_lease_http_acquire_renew_conflict_expiry_takeover_and_redacted_debug() {
    let server = EditLeaseTestServer::spawn(true, 120).await;
    let alice = server
        .provision_actor(
            "alice_lease@veil.test",
            "Alice!Pass194",
            false,
            "dev_alice_1",
        )
        .await;
    let bob = server
        .provision_actor("bob_lease@veil.test", "Bob!Pass1940", false, "dev_bob_1")
        .await;

    // Enroll a second device for Alice with its own session so we can test same-user-different-device conflict.
    let (alice_access_2, _alice_ref_2, alice_su_2) = server
        .login_actor_fresh_session("alice_lease@veil.test", "Alice!Pass194", &alice.totp_secret)
        .await;
    let alice_dev_2 = server
        .enroll_device(&alice.user_id, &alice_access_2, &alice_su_2, "dev_alice_2")
        .await;

    let ws_id = "ws_lease_1";
    let res_id = "res_doc_1";
    server.seed_resource(ws_id, res_id).await;
    server
        .grant_role(ws_id, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    server
        .grant_role(ws_id, None, &bob.user_id, WorkspaceRole::Editor)
        .await;

    let path = format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease");

    // 1. Acquire with empty body (default 120s TTL)
    let t0 = server.clock.now();
    let (status, body, _) = server
        .dpop_request(
            Method::POST,
            &path,
            &alice.access_token,
            &alice.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["acquired"], true);
    assert_eq!(body["workspace_id"], ws_id);
    assert_eq!(body["resource_id"], res_id);
    assert_eq!(body["holder_user_id"], alice.user_id);
    assert_eq!(body["is_self"], true);
    let token_1 = body["lease_token"]
        .as_str()
        .expect("holder receives lease_token")
        .to_owned();
    assert_ne!(token_1, "");
    let acquired_at_1: DateTime<Utc> = body["acquired_at"].as_str().unwrap().parse().unwrap();
    let expires_at_1: DateTime<Utc> = body["expires_at"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        expires_at_1 - acquired_at_1,
        TimeDelta::seconds(i64::try_from(DEFAULT_EDIT_LEASE_TTL_SECS).unwrap())
    );
    assert_eq!(acquired_at_1, t0);

    // 2. Renew by same (user, device) after +45s with custom TTL 240s:
    // preserves acquired_at AND lease_token, extends expires_at.
    server.clock.advance_secs(45);
    let t1 = server.clock.now();
    let (status, body, _) = server
        .dpop_request(
            Method::POST,
            &path,
            &alice.access_token,
            &alice.device,
            None,
            serde_json::to_vec(&json!({ "ttl_secs": 240 })).unwrap(),
            Some("application/json"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["acquired"], true);
    assert_eq!(body["is_self"], true);
    assert_eq!(body["lease_token"], token_1);
    let acquired_at_2: DateTime<Utc> = body["acquired_at"].as_str().unwrap().parse().unwrap();
    let expires_at_2: DateTime<Utc> = body["expires_at"].as_str().unwrap().parse().unwrap();
    assert_eq!(acquired_at_2, acquired_at_1);
    assert_eq!(expires_at_2, t1 + TimeDelta::seconds(240));

    // 3. Same-user different-device conflict: 200 OK, acquired=false, is_self=false, NO lease_token!
    let (status, body, _) = server
        .dpop_request(
            Method::POST,
            &path,
            &alice_access_2,
            &alice_dev_2,
            None,
            b"{}".to_vec(),
            Some("application/json"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["acquired"], false);
    assert_eq!(body["holder_user_id"], alice.user_id);
    assert_eq!(body["is_self"], false);
    assert!(
        body.get("lease_token").is_none(),
        "conflict must omit lease_token: {body}"
    );

    // 4. Different-user conflict (Bob): 200 OK, acquired=false, is_self=false, NO lease_token!
    let (status, body, _) = server
        .dpop_request(
            Method::POST,
            &path,
            &bob.access_token,
            &bob.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["acquired"], false);
    assert_eq!(body["holder_user_id"], alice.user_id);
    assert_eq!(body["is_self"], false);
    assert!(body.get("lease_token").is_none());

    // 5. Expiry takeover at exact boundary (expires_at <= now): Bob acquires with fresh token & acquired_at!
    server.clock.advance_secs(240);
    let t_takeover = server.clock.now();
    let (status, body, _) = server
        .dpop_request(
            Method::POST,
            &path,
            &bob.access_token,
            &bob.device,
            None,
            serde_json::to_vec(&json!({ "ttl_secs": MIN_EDIT_LEASE_TTL_SECS })).unwrap(),
            Some("application/json"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["acquired"], true);
    assert_eq!(body["holder_user_id"], bob.user_id);
    assert_eq!(body["is_self"], true);
    let token_bob = body["lease_token"].as_str().unwrap().to_owned();
    assert_ne!(token_bob, token_1);
    let bob_acquired_at: DateTime<Utc> = body["acquired_at"].as_str().unwrap().parse().unwrap();
    let bob_expires_at: DateTime<Utc> = body["expires_at"].as_str().unwrap().parse().unwrap();
    assert_eq!(bob_acquired_at, t_takeover);
    assert_eq!(
        bob_expires_at,
        t_takeover + TimeDelta::seconds(i64::try_from(MIN_EDIT_LEASE_TTL_SECS).unwrap())
    );

    // 6. Redacted Debug verification for store lease types
    let secret_raw = "super_secret_lease_token_never_log_me_999";
    let rec = DocumentEditLeaseRecord {
        workspace_id: WorkspaceId::new(ws_id).unwrap(),
        resource_id: ResourceId::new(res_id).unwrap(),
        holder_user_id: UserId::new(&bob.user_id).unwrap(),
        holder_device_id: DeviceId::new(&bob.device.device_id).unwrap(),
        lease_token: SecretString::new(secret_raw),
        acquired_at: t_takeover,
        expires_at: bob_expires_at,
    };
    let rec_dbg = format!("{rec:?}");
    assert!(rec_dbg.contains("[REDACTED]"));
    assert!(!rec_dbg.contains(secret_raw));

    let res = AcquireEditLeaseResult {
        acquired: true,
        workspace_id: rec.workspace_id.clone(),
        resource_id: rec.resource_id.clone(),
        holder_user_id: rec.holder_user_id.clone(),
        holder_device_id: rec.holder_device_id.clone(),
        lease_token: Some(SecretString::new(secret_raw)),
        acquired_at: t_takeover,
        expires_at: bob_expires_at,
    };
    let res_dbg = format!("{res:?}");
    assert!(res_dbg.contains("[REDACTED]"));
    assert!(!res_dbg.contains(secret_raw));
}

#[tokio::test]
async fn edit_lease_http_release_force_release_authorization_step_up_and_opaque_audit() {
    let server = EditLeaseTestServer::spawn(true, 120).await;
    let global_admin = server
        .provision_actor("gadmin_194@veil.test", "GAdmin!Pass194", true, "dev_gadmin")
        .await;
    let owner = server
        .provision_actor("owner_194@veil.test", "Owner!Pass194", false, "dev_owner")
        .await;
    let ws_admin = server
        .provision_actor(
            "wsadmin_194@veil.test",
            "WsAdmin!Pass194",
            false,
            "dev_wsadm",
        )
        .await;
    let res_only_admin = server
        .provision_actor(
            "resadm_194@veil.test",
            "ResAdm!Pass194",
            false,
            "dev_resadm",
        )
        .await;
    let editor_a = server
        .provision_actor("edita_194@veil.test", "EditA!Pass194", false, "dev_edita")
        .await;
    let editor_b = server
        .provision_actor("editb_194@veil.test", "EditB!Pass194", false, "dev_editb")
        .await;
    let viewer = server
        .provision_actor("view_194@veil.test", "View!Pass194", false, "dev_view")
        .await;

    let ws_id = "ws_force_1";
    let res_id = "res_force_doc";
    server.seed_resource(ws_id, res_id).await;
    server
        .grant_role(ws_id, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    server
        .grant_role(ws_id, None, &ws_admin.user_id, WorkspaceRole::Admin)
        .await;
    server
        .grant_role(
            ws_id,
            Some(res_id),
            &res_only_admin.user_id,
            WorkspaceRole::Admin,
        )
        .await;
    server
        .grant_role(ws_id, None, &editor_a.user_id, WorkspaceRole::Editor)
        .await;
    server
        .grant_role(ws_id, None, &editor_b.user_id, WorkspaceRole::Editor)
        .await;
    server
        .grant_role(ws_id, None, &viewer.user_id, WorkspaceRole::Viewer)
        .await;

    let base_path = format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease");
    let force_path = format!("{base_path}?force=true");

    // Editor A acquires lease
    let (st, body, _) = server
        .dpop_request(
            Method::POST,
            &base_path,
            &editor_a.access_token,
            &editor_a.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let lease_token = body["lease_token"].as_str().unwrap().to_owned();

    // Non-holder Editor B calling DELETE ?force=false -> 200 OK released=false, lease intact!
    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &base_path,
            &editor_b.access_token,
            &editor_b.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["released"], false);
    assert_eq!(body["forced"], false);
    assert!(body.get("previous_holder_user_id").is_none());

    // Editor B calling DELETE ?force=true WITH step-up -> 403 ROLE_INSUFFICIENT
    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &force_path,
            &editor_b.access_token,
            &editor_b.device,
            Some(&editor_b.step_up_token),
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error"]["code"], "ROLE_INSUFFICIENT");

    // Viewer calling DELETE ?force=true WITH step-up -> 403 ROLE_INSUFFICIENT
    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &force_path,
            &viewer.access_token,
            &viewer.device,
            Some(&viewer.step_up_token),
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error"]["code"], "ROLE_INSUFFICIENT");

    // Non-member Global Admin calling DELETE ?force=true WITH step-up -> 403 NO_ROLE_ASSIGNMENT (NO bypass!)
    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &force_path,
            &global_admin.access_token,
            &global_admin.device,
            Some(&global_admin.step_up_token),
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error"]["code"], "NO_ROLE_ASSIGNMENT");

    // Resource-only Admin calling DELETE ?force=true WITH step-up -> 403 ROLE_INSUFFICIENT
    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &force_path,
            &res_only_admin.access_token,
            &res_only_admin.device,
            Some(&res_only_admin.step_up_token),
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error"]["code"], "ROLE_INSUFFICIENT");

    // Workspace Owner calling DELETE ?force=true WITHOUT X-Veil-Step-Up -> 403 TOTP_STEP_UP_REQUIRED
    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &force_path,
            &owner.access_token,
            &owner.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["error"]["code"], "TOTP_STEP_UP_REQUIRED");

    // Lease is still held by Editor A
    let (st, body, _) = server
        .dpop_request(
            Method::GET,
            &base_path,
            &owner.access_token,
            &owner.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["lease"]["holder_user_id"], editor_a.user_id);

    // Workspace Admin calling DELETE ?force=true WITH valid X-Veil-Step-Up -> 200 OK + opaque audit log!
    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &force_path,
            &ws_admin.access_token,
            &ws_admin.device,
            Some(&ws_admin.step_up_token),
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "body: {body}");
    assert_eq!(body["released"], true);
    assert_eq!(body["forced"], true);
    assert_eq!(body["workspace_id"], ws_id);
    assert_eq!(body["resource_id"], res_id);
    assert_eq!(body["previous_holder_user_id"], editor_a.user_id);

    // Verify audit chain & strict zero-knowledge opaque metadata
    assert!(server.audit_store.verify_chain().await.unwrap() >= 1);
    let entries = server
        .audit_store
        .list_audit_entries(Some(&WorkspaceId::new(ws_id).unwrap()))
        .await
        .unwrap();
    let force_entry = entries
        .iter()
        .find(|e| e.action == "edit_lease.force_release")
        .expect("edit_lease.force_release audit entry present");
    assert_eq!(force_entry.decision, "allow");
    assert_eq!(force_entry.reason_code, "FORCE_RELEASED");
    assert_eq!(force_entry.actor_user_id, ws_admin.user_id);
    assert_eq!(
        force_entry.actor_device_id.as_deref(),
        Some(ws_admin.device.device_id.as_str())
    );
    assert_eq!(force_entry.workspace_id.as_deref(), Some(ws_id));
    assert_eq!(force_entry.resource_id.as_deref(), Some(res_id));
    assert_eq!(
        force_entry.metadata_json["previous_holder_user_id"],
        editor_a.user_id
    );
    assert_eq!(force_entry.metadata_json["released"], true);
    let serialized_audit = serde_json::to_string(force_entry).unwrap();
    assert!(!serialized_audit.contains(&lease_token));

    // Re-acquire and verify holder self-release (force=false) works without step-up
    let (st, _, _) = server
        .dpop_request(
            Method::POST,
            &base_path,
            &editor_a.access_token,
            &editor_a.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &base_path,
            &editor_a.access_token,
            &editor_a.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["released"], true);
    assert_eq!(body["forced"], false);
    assert_eq!(body["previous_holder_user_id"], editor_a.user_id);

    // Owner force-release when no active lease -> 200 OK released=false + NO_ACTIVE_LEASE audit event
    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &force_path,
            &owner.access_token,
            &owner.device,
            Some(&owner.step_up_token),
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["released"], false);
    assert_eq!(body["forced"], true);
    assert!(body.get("previous_holder_user_id").is_none());
}

#[tokio::test]
async fn edit_lease_http_get_single_and_list_workspace_leases_pagination_and_zero_token() {
    let server = EditLeaseTestServer::spawn(true, 120).await;
    let alice = server
        .provision_actor("alice_list@veil.test", "Alice!Pass194", false, "dev_al_l1")
        .await;
    let viewer = server
        .provision_actor("view_list@veil.test", "View!Pass194", false, "dev_vw_l1")
        .await;
    let res_guest = server
        .provision_actor("guest_list@veil.test", "Guest!Pass194", false, "dev_gs_l1")
        .await;
    let outsider = server
        .provision_actor("out_list@veil.test", "Out!Pass1940", true, "dev_out_l1")
        .await;

    let ws_id = "ws_list_1";
    for res_id in ["res_d", "res_b", "res_a", "res_c"] {
        server.seed_resource(ws_id, res_id).await;
    }
    server
        .grant_role(ws_id, None, &alice.user_id, WorkspaceRole::Editor)
        .await;
    server
        .grant_role(ws_id, None, &viewer.user_id, WorkspaceRole::Viewer)
        .await;
    server
        .grant_role(
            ws_id,
            Some("res_a"),
            &res_guest.user_id,
            WorkspaceRole::Viewer,
        )
        .await;

    // Single GET before any lease
    let (st, body, _) = server
        .dpop_request(
            Method::GET,
            &format!("/v1/workspaces/{ws_id}/resources/res_a/edit-lease"),
            &viewer.access_token,
            &viewer.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["active"], false);
    assert!(body.get("lease").is_none());

    // Acquire res_d with short 30s TTL, then advance +31s so res_d expires, then acquire res_c, res_a, res_b
    let (st, _, _) = server
        .dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws_id}/resources/res_d/edit-lease"),
            &alice.access_token,
            &alice.device,
            None,
            serde_json::to_vec(&json!({ "ttl_secs": 30 })).unwrap(),
            Some("application/json"),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    server.clock.advance_secs(31);

    let mut acquired_tokens = Vec::new();
    for res_id in ["res_c", "res_a", "res_b"] {
        let (st, body, _) = server
            .dpop_request(
                Method::POST,
                &format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease"),
                &alice.access_token,
                &alice.device,
                None,
                serde_json::to_vec(&json!({ "ttl_secs": 180 })).unwrap(),
                Some("application/json"),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        acquired_tokens.push(body["lease_token"].as_str().unwrap().to_owned());
    }

    // Single GET on expired res_d -> active=false
    let (st, body, _) = server
        .dpop_request(
            Method::GET,
            &format!("/v1/workspaces/{ws_id}/resources/res_d/edit-lease"),
            &viewer.access_token,
            &viewer.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["active"], false);

    // Single GET on active res_a by holder -> is_self=true, NEVER contains lease_token or holder_device_id
    let (st, body, _) = server
        .dpop_request(
            Method::GET,
            &format!("/v1/workspaces/{ws_id}/resources/res_a/edit-lease"),
            &alice.access_token,
            &alice.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["lease"]["is_self"], true);
    let body_str = body.to_string();
    assert!(!body_str.contains("lease_token"));
    assert!(!body_str.contains("holder_device_id"));
    for tok in &acquired_tokens {
        assert!(!body_str.contains(tok));
    }

    // Single GET on active res_a by resource-only guest -> 200 OK, is_self=false
    let (st, body, _) = server
        .dpop_request(
            Method::GET,
            &format!("/v1/workspaces/{ws_id}/resources/res_a/edit-lease"),
            &res_guest.access_token,
            &res_guest.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["lease"]["is_self"], false);

    // Workspace list by Viewer -> strictly sorted ["res_a", "res_b", "res_c"], truncated=false, zero tokens
    let (st, body, _) = server
        .dpop_request(
            Method::GET,
            &format!("/v1/workspaces/{ws_id}/edit-leases"),
            &viewer.access_token,
            &viewer.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "body: {body}");
    assert_eq!(body["workspace_id"], ws_id);
    assert_eq!(body["truncated"], false);
    let ids: Vec<&str> = body["leases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["resource_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["res_a", "res_b", "res_c"]);
    assert!(
        body["leases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["is_self"] == false && item.get("lease_token").is_none())
    );

    // Bounded pagination: ?limit=2 -> truncated=true
    let (st, body, _) = server
        .dpop_request(
            Method::GET,
            &format!("/v1/workspaces/{ws_id}/edit-leases?limit=2"),
            &alice.access_token,
            &alice.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["truncated"], true);
    let ids: Vec<&str> = body["leases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["resource_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["res_a", "res_b"]);
    assert!(
        body["leases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["is_self"] == true)
    );

    // Invalid limits -> 400 INVALID_PAGINATION
    for bad_limit in [0, 501] {
        let (st, body, _) = server
            .dpop_request(
                Method::GET,
                &format!("/v1/workspaces/{ws_id}/edit-leases?limit={bad_limit}"),
                &viewer.access_token,
                &viewer.device,
                None,
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["error"]["code"], "INVALID_PAGINATION");
    }

    // Invalid / unknown query params -> 400 INVALID_QUERY
    for bad_qs in ["?limit=abc", "?limit=10&extra=1"] {
        let (st, body, _) = server
            .dpop_request(
                Method::GET,
                &format!("/v1/workspaces/{ws_id}/edit-leases{bad_qs}"),
                &viewer.access_token,
                &viewer.device,
                None,
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["error"]["code"], "INVALID_QUERY");
    }

    // Non-member Global Admin and resource-only guest rejected 403 on workspace list
    for actor in [&outsider, &res_guest] {
        let (st, body, _) = server
            .dpop_request(
                Method::GET,
                &format!("/v1/workspaces/{ws_id}/edit-leases"),
                &actor.access_token,
                &actor.device,
                None,
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "body: {body}");
    }
}

#[tokio::test]
async fn edit_lease_http_validation_403_before_404_mandatory_dpop_and_rate_limiting() {
    let server = EditLeaseTestServer::spawn(false, 20).await;
    let editor = server
        .provision_actor("ed_val@veil.test", "EdVal!Pass194", false, "dev_ed_val")
        .await;
    let viewer = server
        .provision_actor("vw_val@veil.test", "VwVal!Pass194", false, "dev_vw_val")
        .await;
    let outsider = server
        .provision_actor("out_val@veil.test", "OutVal!Pass194", false, "dev_out_val")
        .await;

    // Register a legacy user WITHOUT any Ed25519 device
    let resp = server
        .client
        .post(server.url("/v1/auth/register"))
        .json(&json!({ "username": "legacy_no_dpop@veil.test", "password": "Legacy!Pass194" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let login_json: Value = server
        .client
        .post(server.url("/v1/auth/login"))
        .json(&json!({ "username": "legacy_no_dpop@veil.test", "password": "Legacy!Pass194" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let legacy_user_id = login_json["user_id"].as_str().unwrap().to_owned();
    let legacy_token = login_json["access_token"].as_str().unwrap().to_owned();

    let ws_id = "ws_val_1";
    let res_id = "res_val_1";
    server.seed_resource(ws_id, res_id).await;
    server
        .grant_role(ws_id, None, &editor.user_id, WorkspaceRole::Editor)
        .await;
    server
        .grant_role(ws_id, None, &viewer.user_id, WorkspaceRole::Viewer)
        .await;
    server
        .grant_role(ws_id, None, &legacy_user_id, WorkspaceRole::Editor)
        .await;

    // 1. Mandatory DPoP even when VEIL_REQUIRE_DEVICE_POP=false -> 401 DPOP_PROOF_MISSING on all 4 routes
    for (method, path) in [
        (
            Method::POST,
            format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease"),
        ),
        (
            Method::DELETE,
            format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease"),
        ),
        (
            Method::GET,
            format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease"),
        ),
        (Method::GET, format!("/v1/workspaces/{ws_id}/edit-leases")),
    ] {
        let resp = server
            .client
            .request(method.clone(), server.url(&path))
            .bearer_auth(&legacy_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "DPOP_PROOF_MISSING");
    }

    // 2. Manifest resource IDs rejected 400 RESERVED_MANIFEST_RESOURCE_ID
    for manifest_id in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        for method in [Method::POST, Method::DELETE, Method::GET] {
            let (st, body, _) = server
                .dpop_request(
                    method,
                    &format!("/v1/workspaces/{ws_id}/resources/{manifest_id}/edit-lease"),
                    &editor.access_token,
                    &editor.device,
                    None,
                    Vec::new(),
                    None,
                )
                .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
            assert_eq!(body["error"]["code"], "RESERVED_MANIFEST_RESOURCE_ID");
        }
    }

    // 3. TTL bounds (< 30 or > 300) -> 400 INVALID_EDIT_LEASE_TTL
    for bad_ttl in [
        0u64,
        MIN_EDIT_LEASE_TTL_SECS - 1,
        MAX_EDIT_LEASE_TTL_SECS + 1,
    ] {
        let (st, body, _) = server
            .dpop_request(
                Method::POST,
                &format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease"),
                &editor.access_token,
                &editor.device,
                None,
                serde_json::to_vec(&json!({ "ttl_secs": bad_ttl })).unwrap(),
                Some("application/json"),
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["error"]["code"], "INVALID_EDIT_LEASE_TTL");
    }

    // 4. Unknown JSON field & oversized body & invalid query
    let (st, body, _) = server
        .dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease"),
            &editor.access_token,
            &editor.device,
            None,
            serde_json::to_vec(&json!({ "ttl_secs": 60, "filename": "secret.md" })).unwrap(),
            Some("application/json"),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "INVALID_REQUEST");

    let oversized = vec![b' '; 4097];
    let (st, body, _) = server
        .dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease"),
            &editor.access_token,
            &editor.device,
            None,
            oversized,
            Some("application/json"),
        )
        .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE, "body: {body}");
    assert_eq!(body["error"]["code"], "PAYLOAD_TOO_LARGE");

    let (st, body, _) = server
        .dpop_request(
            Method::DELETE,
            &format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease?force=maybe"),
            &editor.access_token,
            &editor.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["error"]["code"], "INVALID_QUERY");

    // 5. Viewer cannot acquire -> 403 ROLE_INSUFFICIENT
    let (st, body, _) = server
        .dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws_id}/resources/{res_id}/edit-lease"),
            &viewer.access_token,
            &viewer.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ROLE_INSUFFICIENT");

    // 6. 403-before-404 (zero existence oracle on missing resource!)
    let missing_path = format!("/v1/workspaces/{ws_id}/resources/res_nonexistent/edit-lease");
    for method in [Method::POST, Method::DELETE, Method::GET] {
        let (st, body, _) = server
            .dpop_request(
                method.clone(),
                &missing_path,
                &outsider.access_token,
                &outsider.device,
                None,
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "outsider {method}: {body}");
        assert_eq!(body["error"]["code"], "NO_ROLE_ASSIGNMENT");

        let (st, body, _) = server
            .dpop_request(
                method.clone(),
                &missing_path,
                &editor.access_token,
                &editor.device,
                None,
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "editor {method}: {body}");
        assert_eq!(body["error"]["code"], "NOT_FOUND");
    }

    // 7. Rate limiter: dedicated server with max 2 requests / 60s
    let rl_server = EditLeaseTestServer::spawn(true, 2).await;
    let u = rl_server
        .provision_actor("rl_user@veil.test", "RlUser!Pass194", false, "dev_rl_1")
        .await;
    let (u_acc_2, _, u_su_2) = rl_server
        .login_actor_fresh_session("rl_user@veil.test", "RlUser!Pass194", &u.totp_secret)
        .await;
    let u_dev_2 = rl_server
        .enroll_device(&u.user_id, &u_acc_2, &u_su_2, "dev_rl_2")
        .await;
    rl_server.seed_resource("ws_rl", "res_rl").await;
    rl_server
        .grant_role("ws_rl", None, &u.user_id, WorkspaceRole::Editor)
        .await;
    let rl_path = "/v1/workspaces/ws_rl/resources/res_rl/edit-lease";
    for _ in 0..2 {
        let (st, _, _) = rl_server
            .dpop_request(
                Method::GET,
                rl_path,
                &u.access_token,
                &u.device,
                None,
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, body, headers) = rl_server
        .dpop_request(
            Method::GET,
            rl_path,
            &u.access_token,
            &u.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "body: {body}");
    assert_eq!(body["error"]["code"], "EDIT_LEASE_RATE_LIMITED");
    assert!(headers.contains_key(reqwest::header::RETRY_AFTER));

    // Different device on same user has its own bucket -> still 200 OK
    let (st, _, _) = rl_server
        .dpop_request(
            Method::GET,
            rl_path,
            &u_acc_2,
            &u_dev_2,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn edit_lease_all_automatic_cascade_release_sites_in_memory() {
    let now = Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap();
    let (id_store, policy_store, kv_store) =
        InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);

    run_all_cascade_release_assertions(&id_store, &policy_store, &kv_store, now).await;

    // Also verify HTTP POST /v1/auth/logout releases leases held by the logged-out session's bound device!
    let server = EditLeaseTestServer::spawn(true, 120).await;
    let alice = server
        .provision_actor("logout_194@veil.test", "Logout!Pass194", false, "dev_lo_1")
        .await;
    let (acc_2, _ref_2, su_2) = server
        .login_actor_fresh_session("logout_194@veil.test", "Logout!Pass194", &alice.totp_secret)
        .await;
    let dev_2 = server
        .enroll_device(&alice.user_id, &acc_2, &su_2, "dev_lo_2")
        .await;

    let ws_id = "ws_logout";
    server.seed_resource(ws_id, "res_lo_1").await;
    server.seed_resource(ws_id, "res_lo_2").await;
    server
        .grant_role(ws_id, None, &alice.user_id, WorkspaceRole::Editor)
        .await;

    // dev_1 acquires res_lo_1; dev_2 acquires res_lo_2
    let (st, _, _) = server
        .dpop_request(
            Method::POST,
            "/v1/workspaces/ws_logout/resources/res_lo_1/edit-lease",
            &alice.access_token,
            &alice.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = server
        .dpop_request(
            Method::POST,
            "/v1/workspaces/ws_logout/resources/res_lo_2/edit-lease",
            &acc_2,
            &dev_2,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Logout session 1 (bound to dev_1) via POST /v1/auth/logout
    let resp = server
        .client
        .post(server.url("/v1/auth/logout"))
        .bearer_auth(&alice.access_token)
        .json(&json!({ "refresh_token": alice.refresh_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // res_lo_1 lease MUST be released; res_lo_2 (dev_2) MUST still be active!
    let (st, body, _) = server
        .dpop_request(
            Method::GET,
            "/v1/workspaces/ws_logout/edit-leases",
            &acc_2,
            &dev_2,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let leases = body["leases"].as_array().unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0]["resource_id"], "res_lo_2");

    // Verify InMemory opportunistic pruning deletes expired rows and keeps active rows
    let prune_now = server.clock.now() + TimeDelta::seconds(600);
    let pruned = server
        .key_vault
        .prune_expired_edit_leases(prune_now)
        .await
        .unwrap();
    assert_eq!(pruned, 1);
}

/// Shared parity test body exercising ALL 9+ automatic cascade release sites on BOTH
/// `InMemory*` and `Postgres*` store triples!
async fn run_all_cascade_release_assertions(
    id_store: &dyn IdentityStore,
    policy_store: &dyn PolicyStore,
    kv_store: &dyn KeyVaultStore,
    now: DateTime<Utc>,
) {
    let tag = unique_id("cas");
    let ws1 = WorkspaceId::new(format!("ws1_{tag}")).unwrap();
    let ws2 = WorkspaceId::new(format!("ws2_{tag}")).unwrap();
    let r1 = ResourceId::new(format!("res1_{tag}")).unwrap();
    let r2 = ResourceId::new(format!("res2_{tag}")).unwrap();
    let r3 = ResourceId::new(format!("res3_{tag}")).unwrap();

    // Provision 3 accounts: owner, alice, bob
    let owner_uid = UserId::new(format!("usr_own_{tag}")).unwrap();
    let alice_uid = UserId::new(format!("usr_ali_{tag}")).unwrap();
    let bob_uid = UserId::new(format!("usr_bob_{tag}")).unwrap();
    for (uid, uname) in [
        (&owner_uid, format!("own_{tag}@veil.test")),
        (&alice_uid, format!("ali_{tag}@veil.test")),
        (&bob_uid, format!("bob_{tag}@veil.test")),
    ] {
        id_store
            .create_account(make_store_account(uid.as_str(), &uname, now))
            .await
            .unwrap();
    }

    // Create resources in ws1 & ws2
    for (ws, res) in [(&ws1, &r1), (&ws1, &r2), (&ws2, &r3)] {
        kv_store
            .create_opaque_resource(make_store_resource(
                ws.as_str(),
                res.as_str(),
                owner_uid.as_str(),
                now,
            ))
            .await
            .unwrap();
    }

    // Register devices
    let own_dev = StoreTestDevice::generate(owner_uid.as_str(), &format!("dev_own_{tag}"), now);
    let ali_d1 = StoreTestDevice::generate(alice_uid.as_str(), &format!("dev_ali1_{tag}"), now);
    let ali_d2 = StoreTestDevice::generate(alice_uid.as_str(), &format!("dev_ali2_{tag}"), now);
    let ali_d3 = StoreTestDevice::generate(alice_uid.as_str(), &format!("dev_ali3_{tag}"), now);
    let bob_d1 = StoreTestDevice::generate(bob_uid.as_str(), &format!("dev_bob1_{tag}"), now);
    let bob_d2 = StoreTestDevice::generate(bob_uid.as_str(), &format!("dev_bob2_{tag}"), now);

    for dev in [&own_dev, &ali_d1, &ali_d2, &ali_d3, &bob_d1, &bob_d2] {
        kv_store
            .register_device_key(dev.record.clone())
            .await
            .unwrap();
    }

    // Seed baseline edit roles for owner & alice on ws1/ws2 and bob on ws2
    for (ws, uid, role) in [
        (&ws1, &owner_uid, WorkspaceRole::Owner),
        (&ws2, &owner_uid, WorkspaceRole::Owner),
        (&ws1, &alice_uid, WorkspaceRole::Editor),
        (&ws2, &alice_uid, WorkspaceRole::Editor),
        (&ws2, &bob_uid, WorkspaceRole::Editor),
    ] {
        policy_store
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: None,
                user_id: uid.clone(),
                role,
                granted_by: owner_uid.clone(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    // Create active device-bound sessions for direct store lease acquisitions
    let s_own = make_store_session(
        owner_uid.as_str(),
        Some(own_dev.record.device_id.as_str()),
        now,
    );
    let s_ali_d1 = make_store_session(
        alice_uid.as_str(),
        Some(ali_d1.record.device_id.as_str()),
        now,
    );
    let s1 = make_store_session(
        alice_uid.as_str(),
        Some(ali_d2.record.device_id.as_str()),
        now,
    );
    let s_bob_d1 = make_store_session(
        bob_uid.as_str(),
        Some(bob_d1.record.device_id.as_str()),
        now,
    );
    let s_bob_d2 = make_store_session(
        bob_uid.as_str(),
        Some(bob_d2.record.device_id.as_str()),
        now,
    );
    for sess in [&s_own, &s_ali_d1, &s1, &s_bob_d1, &s_bob_d2] {
        id_store
            .create_session(sess.clone(), 1, TEST_SESSION_LIMITS)
            .await
            .unwrap();
    }

    // --- Site 1: revoke_device_key ---
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r1,
            &alice_uid,
            &ali_d1.record.device_id,
            s_ali_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r2,
            &alice_uid,
            &ali_d2.record.device_id,
            s1.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    kv_store
        .revoke_device_key(&ali_d1.record.device_id, now)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r1, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_some()
    );

    // --- Site 8a: revoke_session + replay safety ---
    id_store.revoke_session(s1.session_id, now).await.unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_none(),
        "revoke_session must release lease held by session's bound device"
    );

    // Re-acquire on ali_d2 under a NEW session, then replay revoke_session(old s1):
    // must NOT clobber the newer session's lease!
    let s2 = make_store_session(
        alice_uid.as_str(),
        Some(ali_d2.record.device_id.as_str()),
        now,
    );
    id_store
        .create_session(s2.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r2,
            &alice_uid,
            &ali_d2.record.device_id,
            s2.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    id_store.revoke_session(s1.session_id, now).await.unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_some(),
        "replayed revoke_session must NOT delete lease acquired by a newer session on same device"
    );

    // --- Site 8c: rotate_password_hash ---
    let s3 = make_store_session(
        alice_uid.as_str(),
        Some(ali_d3.record.device_id.as_str()),
        now,
    );
    id_store
        .create_session(s3.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws2,
            &r3,
            &alice_uid,
            &ali_d3.record.device_id,
            s3.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    id_store
        .rotate_password_hash(PasswordRotation {
            user_id: alice_uid.clone(),
            expected_credentials_version: 1,
            new_password_hash: "$argon2id$v=19$m=1024,t=1,p=1$bmV3c2FsdA$bmV3aGFzaA".to_owned(),
            keep_session_id: s2.session_id,
            step_up_assertion_id: None,
            now,
        })
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_some(),
        "rotate_password_hash preserves keep_session device lease"
    );
    assert!(
        kv_store
            .get_edit_lease(&ws2, &r3, now)
            .await
            .unwrap()
            .is_none(),
        "rotate_password_hash releases revoked session device lease"
    );

    // --- Site 8b: revoke_sessions_for_device ---
    id_store
        .revoke_sessions_for_device(&ali_d2.record.device_id, now)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_none(),
        "revoke_sessions_for_device must release device's leases"
    );

    // --- Site 4: append_device_roster_statement (revoking ali_d2, keeping ali_d3) ---
    let ali_root_sk = gen_ed25519();
    let (ali_root_req, ali_gen_hash) =
        make_register_root_req(alice_uid.as_str(), &ali_root_sk, &[&ali_d2, &ali_d3], now);
    kv_store
        .register_account_root_identity(ali_root_req)
        .await
        .unwrap();
    let s_ali_d2_roster = make_store_session(
        alice_uid.as_str(),
        Some(ali_d2.record.device_id.as_str()),
        now,
    );
    let s_ali_d3_roster = make_store_session(
        alice_uid.as_str(),
        Some(ali_d3.record.device_id.as_str()),
        now,
    );
    for sess in [&s_ali_d2_roster, &s_ali_d3_roster] {
        id_store
            .create_session(sess.clone(), 2, TEST_SESSION_LIMITS)
            .await
            .unwrap();
    }
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r1,
            &alice_uid,
            &ali_d2.record.device_id,
            s_ali_d2_roster.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r2,
            &alice_uid,
            &ali_d3.record.device_id,
            s_ali_d3_roster.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    let (roster_req, _) = make_append_roster_req(
        alice_uid.as_str(),
        &ali_d3.record.device_id,
        &ali_root_sk,
        1,
        2,
        ali_gen_hash,
        vec![
            ali_d2.roster_entry(RosterDeviceStatus::Revoked, Some(now.timestamp())),
            ali_d3.roster_entry(RosterDeviceStatus::Active, None),
        ],
        now,
    );
    kv_store
        .append_device_roster_statement(roster_req)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r1, now)
            .await
            .unwrap()
            .is_none(),
        "roster-revoked device lease must be released"
    );
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_some(),
        "roster-active device lease must remain intact"
    );

    // --- Site 5: reset_account_root_identity ---
    let ali_root_sk_2 = gen_ed25519();
    kv_store
        .reset_account_root_identity(ResetAccountRootRequest {
            user_id: alice_uid.clone(),
            new_root_signing_pk_ed25519: ed25519_pk_bytes(&ali_root_sk_2),
            signature_algorithm: SigningAlgorithm::Ed25519,
            new_pq_signing_pk: None,
            now,
        })
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_none(),
        "reset_account_root_identity must release all user leases"
    );

    // --- Site 6a, 6b, 6c, 6d: PolicyStore role revocations & Viewer downgrades ---
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws1.clone(),
            resource_id: None,
            user_id: owner_uid.clone(),
            role: WorkspaceRole::Owner,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws1.clone(),
            resource_id: None,
            user_id: bob_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws1.clone(),
            resource_id: Some(r2.clone()),
            user_id: bob_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    kv_store
        .acquire_edit_lease(
            &ws1,
            &r1,
            &bob_uid,
            &bob_d1.record.device_id,
            s_bob_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r2,
            &bob_uid,
            &bob_d1.record.device_id,
            s_bob_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();

    // 6b: revoke_workspace_level_role_only -> releases r1, preserves r2 (independent res-scoped Editor)!
    policy_store
        .revoke_workspace_level_role_only(&ws1, &bob_uid, now)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r1, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_some()
    );

    // 6a (resource-scoped): revoke_role_assignment(Some(r2)) -> no ws edit role, so r2 lease released!
    policy_store
        .revoke_role_assignment(&ws1, Some(&r2), &bob_uid, now)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_none()
    );

    // 6a (resource-scoped WITH ws Editor): revoking resource role must NOT release lease while ws Editor active
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws1.clone(),
            resource_id: None,
            user_id: bob_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws1.clone(),
            resource_id: Some(r2.clone()),
            user_id: bob_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r2,
            &bob_uid,
            &bob_d1.record.device_id,
            s_bob_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    policy_store
        .revoke_role_assignment(&ws1, Some(&r2), &bob_uid, now)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_some()
    );

    // 6d: assign_role_assignment_atomic downgrade to Viewer -> releases r2!
    policy_store
        .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
            assignment: WorkspaceRoleAssignment {
                workspace_id: ws1.clone(),
                resource_id: None,
                user_id: bob_uid.clone(),
                role: WorkspaceRole::Viewer,
                granted_by: owner_uid.clone(),
                granted_at: now,
                revoked_at: None,
            },
            actor_is_global_admin: false,
        })
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_none()
    );

    // 6c: revoke_role_assignment_atomic (full workspace cascade)
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws1.clone(),
            resource_id: None,
            user_id: bob_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r1,
            &bob_uid,
            &bob_d1.record.device_id,
            s_bob_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    policy_store
        .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
            workspace_id: ws1.clone(),
            resource_id: None,
            workspace_only: false,
            target_user_id: bob_uid.clone(),
            actor_user_id: owner_uid.clone(),
            actor_is_global_admin: false,
            now,
        })
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r1, now)
            .await
            .unwrap()
            .is_none()
    );

    // --- Site 7: append_workspace_authority_statement (Viewer downgrade AND member removal!) ---
    let own_root_sk = gen_ed25519();
    let bob_root_sk = gen_ed25519();
    let (own_root_req, _) =
        make_register_root_req(owner_uid.as_str(), &own_root_sk, &[&own_dev], now);
    kv_store
        .register_account_root_identity(own_root_req)
        .await
        .unwrap();
    let (bob_root_req, _) =
        make_register_root_req(bob_uid.as_str(), &bob_root_sk, &[&bob_d1, &bob_d2], now);
    kv_store
        .register_account_root_identity(bob_root_req)
        .await
        .unwrap();

    let (auth_gen_req, auth_gen_hash) = make_append_authority_req(
        ws1.as_str(),
        1,
        [0u8; 32],
        owner_uid.as_str(),
        &own_root_sk,
        &[
            (
                owner_uid.as_str(),
                WorkspaceAuthorityRole::Owner,
                &own_root_sk,
            ),
            (
                bob_uid.as_str(),
                WorkspaceAuthorityRole::Editor,
                &bob_root_sk,
            ),
        ],
        now,
    );
    policy_store
        .append_workspace_authority_statement(auth_gen_req)
        .await
        .unwrap();

    // Give Bob an extra resource-scoped Editor on r2; acquire leases on r1 and r2.
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws1.clone(),
            resource_id: Some(r2.clone()),
            user_id: bob_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r1,
            &bob_uid,
            &bob_d1.record.device_id,
            s_bob_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r2,
            &bob_uid,
            &bob_d1.record.device_id,
            s_bob_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();

    // Seq 2: Downgrade Bob to Viewer (removed_user_id_strings is EMPTY!).
    // Must release r1, preserve r2 (independent resource-scoped Editor)!
    let (auth_down_req, auth_down_hash) = make_append_authority_req(
        ws1.as_str(),
        2,
        auth_gen_hash,
        owner_uid.as_str(),
        &own_root_sk,
        &[
            (
                owner_uid.as_str(),
                WorkspaceAuthorityRole::Owner,
                &own_root_sk,
            ),
            (
                bob_uid.as_str(),
                WorkspaceAuthorityRole::Viewer,
                &bob_root_sk,
            ),
        ],
        now,
    );
    policy_store
        .append_workspace_authority_statement(auth_down_req)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r1, now)
            .await
            .unwrap()
            .is_none(),
        "authority Viewer downgrade must release r1"
    );
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_some(),
        "authority Viewer downgrade must preserve independent resource-scoped Editor lease on r2"
    );

    // Seq 3: Remove Bob completely from workspace -> H-2 revokes all resource roles -> r2 lease released!
    let (auth_remove_req, _) = make_append_authority_req(
        ws1.as_str(),
        3,
        auth_down_hash,
        owner_uid.as_str(),
        &own_root_sk,
        &[(
            owner_uid.as_str(),
            WorkspaceAuthorityRole::Owner,
            &own_root_sk,
        )],
        now,
    );
    policy_store
        .append_workspace_authority_statement(auth_remove_req)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r2, now)
            .await
            .unwrap()
            .is_none(),
        "authority member removal must release all leases including r2"
    );

    // --- Site 9: set_account_status(Suspended) ---
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws1.clone(),
            resource_id: None,
            user_id: bob_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r1,
            &bob_uid,
            &bob_d1.record.device_id,
            s_bob_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    id_store
        .set_account_status(&bob_uid, AccountStatus::Suspended, now)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r1, now)
            .await
            .unwrap()
            .is_none(),
        "set_account_status(Suspended) must release all user leases"
    );
    // Reactivate Bob and create fresh bound sessions for sites 2 & 3
    id_store
        .set_account_status(&bob_uid, AccountStatus::Active, now)
        .await
        .unwrap();
    let s_bob_d1_b = make_store_session(
        bob_uid.as_str(),
        Some(bob_d1.record.device_id.as_str()),
        now,
    );
    let s_bob_d2_b = make_store_session(
        bob_uid.as_str(),
        Some(bob_d2.record.device_id.as_str()),
        now,
    );
    for sess in [&s_bob_d1_b, &s_bob_d2_b] {
        id_store
            .create_session(sess.clone(), 1, TEST_SESSION_LIMITS)
            .await
            .unwrap();
    }

    // --- Site 2: revoke_all_user_keys ---
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r1,
            &bob_uid,
            &bob_d1.record.device_id,
            s_bob_d1_b.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws2,
            &r3,
            &bob_uid,
            &bob_d2.record.device_id,
            s_bob_d2_b.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    kv_store.revoke_all_user_keys(&bob_uid, now).await.unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r1, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        kv_store
            .get_edit_lease(&ws2, &r3, now)
            .await
            .unwrap()
            .is_none()
    );

    // --- Site 3: revoke_account_and_all_keys ---
    kv_store
        .acquire_edit_lease(
            &ws1,
            &r1,
            &owner_uid,
            &own_dev.record.device_id,
            s_own.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    kv_store
        .revoke_account_and_all_keys(&owner_uid, now)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws1, &r1, now)
            .await
            .unwrap()
            .is_none(),
        "revoke_account_and_all_keys must release all user leases"
    );
}

// ===========================================================================
// PART B: Live PostgreSQL 16 Integration & Concurrency Tests
// ===========================================================================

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

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn pg_migration_0014_idempotency_check_constraints_and_fk_cascades() {
    let pool = connect_live_pg_pool(4).await;
    let id_store = PostgresIdentityStore::new(pool.clone());
    let policy_store = PostgresPolicyStore::new(pool.clone());
    let kv_store = PostgresKeyVaultStore::new(pool.clone());

    // Re-running migrate() must be cleanly idempotent
    id_store
        .migrate()
        .await
        .expect("second migrate() must succeed idempotently");

    let tag = unique_id("mig14");
    let now = Utc::now();
    let uid = UserId::new(format!("usr_{tag}")).unwrap();
    let dev = StoreTestDevice::generate(uid.as_str(), &format!("dev_{tag}"), now);
    let ws = WorkspaceId::new(format!("ws_{tag}")).unwrap();
    let res = ResourceId::new(format!("res_{tag}")).unwrap();
    let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

    id_store
        .create_account(make_store_account(
            uid.as_str(),
            &format!("{tag}@veil.test"),
            now,
        ))
        .await
        .unwrap();
    kv_store
        .register_device_key(dev.record.clone())
        .await
        .unwrap();
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let sess = make_store_session(uid.as_str(), Some(dev.record.device_id.as_str()), now);
    id_store
        .create_session(sess.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    kv_store
        .create_opaque_resource(make_store_resource(
            ws.as_str(),
            res.as_str(),
            uid.as_str(),
            now,
        ))
        .await
        .unwrap();
    kv_store
        .create_opaque_resource(make_store_resource(
            ws.as_str(),
            manifest_res.as_str(),
            uid.as_str(),
            now,
        ))
        .await
        .unwrap();

    // 1. CHECK non-manifest resource_id rejected (23514)
    let err = sqlx::query(
        "INSERT INTO document_edit_leases \
         (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
         VALUES ($1, $2, $3, $4, 'tok', $5, $6)",
    )
    .bind(ws.as_str())
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind(uid.as_str())
    .bind(dev.record.device_id.as_str())
    .bind(now)
    .bind(now + TimeDelta::seconds(60))
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err, "23514", "non-manifest CHECK");

    // 2. CHECK expires_at > acquired_at rejected (23514)
    let err = sqlx::query(
        "INSERT INTO document_edit_leases \
         (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
         VALUES ($1, $2, $3, $4, 'tok', $5, $5)",
    )
    .bind(ws.as_str())
    .bind(res.as_str())
    .bind(uid.as_str())
    .bind(dev.record.device_id.as_str())
    .bind(now)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err, "23514", "expires_at > acquired_at CHECK");

    // 3. CHECK char_length(lease_token) > 0 rejected (23514)
    let err = sqlx::query(
        "INSERT INTO document_edit_leases \
         (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
         VALUES ($1, $2, $3, $4, '', $5, $6)",
    )
    .bind(ws.as_str())
    .bind(res.as_str())
    .bind(uid.as_str())
    .bind(dev.record.device_id.as_str())
    .bind(now)
    .bind(now + TimeDelta::seconds(60))
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err, "23514", "non-empty lease_token CHECK");

    // 4. FK on opaque_resources rejected (23503)
    let err = sqlx::query(
        "INSERT INTO document_edit_leases \
         (workspace_id, resource_id, holder_user_id, holder_device_id, lease_token, acquired_at, expires_at) \
         VALUES ($1, 'res_missing_fk', $2, $3, 'tok', $4, $5)",
    )
    .bind(ws.as_str())
    .bind(uid.as_str())
    .bind(dev.record.device_id.as_str())
    .bind(now)
    .bind(now + TimeDelta::seconds(60))
    .execute(&pool)
    .await
    .unwrap_err();
    assert_pg_sqlstate(&err, "23503", "opaque_resources FK");

    // 5. ON DELETE CASCADE from opaque_resources removes document_edit_leases row
    kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &uid,
            &dev.record.device_id,
            sess.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .is_some()
    );
    sqlx::query("DELETE FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2")
        .bind(ws.as_str())
        .bind(res.as_str())
        .execute(&pool)
        .await
        .unwrap();
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM document_edit_leases WHERE workspace_id = $1 AND resource_id = $2",
    )
    .bind(ws.as_str())
    .bind(res.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining, 0);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn pg_edit_lease_full_crud_pruning_and_all_cascade_release_sites_parity() {
    let pool = connect_live_pg_pool(8).await;
    let id_store = PostgresIdentityStore::new(pool.clone());
    let policy_store = PostgresPolicyStore::new(pool.clone());
    let kv_store = PostgresKeyVaultStore::new(pool.clone());
    let now = Utc::now();

    // 1. Run full PG CRUD parity check (acquire, renew, conflict, expiry takeover, release, list, prune)
    let tag = unique_id("pgcrud");
    let ws = WorkspaceId::new(format!("ws_{tag}")).unwrap();
    let r_a = ResourceId::new(format!("res_a_{tag}")).unwrap();
    let r_b = ResourceId::new(format!("res_b_{tag}")).unwrap();
    let r_c = ResourceId::new(format!("res_c_{tag}")).unwrap();
    let u1 = UserId::new(format!("usr1_{tag}")).unwrap();
    let u2 = UserId::new(format!("usr2_{tag}")).unwrap();
    let d1 = StoreTestDevice::generate(u1.as_str(), &format!("dev1_{tag}"), now);
    let d1b = StoreTestDevice::generate(u1.as_str(), &format!("dev1b_{tag}"), now);
    let d2 = StoreTestDevice::generate(u2.as_str(), &format!("dev2_{tag}"), now);

    for (u, name) in [(&u1, format!("u1_{tag}@t")), (&u2, format!("u2_{tag}@t"))] {
        id_store
            .create_account(make_store_account(u.as_str(), &name, now))
            .await
            .unwrap();
        policy_store
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: None,
                user_id: u.clone(),
                role: WorkspaceRole::Editor,
                granted_by: u1.clone(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
    }
    for d in [&d1, &d1b, &d2] {
        kv_store
            .register_device_key(d.record.clone())
            .await
            .unwrap();
    }
    let s_d1 = make_store_session(u1.as_str(), Some(d1.record.device_id.as_str()), now);
    let s_d1b = make_store_session(u1.as_str(), Some(d1b.record.device_id.as_str()), now);
    let s_d2 = make_store_session(u2.as_str(), Some(d2.record.device_id.as_str()), now);
    for sess in [&s_d1, &s_d1b, &s_d2] {
        id_store
            .create_session(sess.clone(), 1, TEST_SESSION_LIMITS)
            .await
            .unwrap();
    }
    for r in [&r_a, &r_b, &r_c] {
        kv_store
            .create_opaque_resource(make_store_resource(
                ws.as_str(),
                r.as_str(),
                u1.as_str(),
                now,
            ))
            .await
            .unwrap();
    }

    let acq1 = kv_store
        .acquire_edit_lease(
            &ws,
            &r_a,
            &u1,
            &d1.record.device_id,
            s_d1.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    assert!(acq1.acquired);
    let tok1 = acq1
        .lease_token
        .as_ref()
        .unwrap()
        .expose_secret()
        .to_owned();

    // Renew preserves acquired_at & token
    let renew = kv_store
        .acquire_edit_lease(
            &ws,
            &r_a,
            &u1,
            &d1.record.device_id,
            s_d1.session_id,
            200,
            now + TimeDelta::seconds(30),
        )
        .await
        .unwrap();
    assert!(renew.acquired);
    assert_eq!(renew.acquired_at, acq1.acquired_at);
    assert_eq!(
        renew.lease_token.as_ref().unwrap().expose_secret(),
        tok1.as_str()
    );

    // Same-user-other-device conflict -> acquired=false, lease_token=None
    let conf_same_user = kv_store
        .acquire_edit_lease(
            &ws,
            &r_a,
            &u1,
            &d1b.record.device_id,
            s_d1b.session_id,
            120,
            now + TimeDelta::seconds(40),
        )
        .await
        .unwrap();
    assert!(!conf_same_user.acquired);
    assert!(conf_same_user.lease_token.is_none());
    assert_eq!(conf_same_user.holder_device_id, d1.record.device_id);

    // Non-holder non-force release -> no-op
    let noop = kv_store
        .release_edit_lease(
            &ws,
            &r_a,
            &u2,
            &d2.record.device_id,
            s_d2.session_id,
            false,
            None,
            now + TimeDelta::seconds(45),
        )
        .await
        .unwrap();
    assert!(!noop.released);

    // Expiry takeover -> fresh token
    let takeover = kv_store
        .acquire_edit_lease(
            &ws,
            &r_a,
            &u2,
            &d2.record.device_id,
            s_d2.session_id,
            60,
            now + TimeDelta::seconds(230),
        )
        .await
        .unwrap();
    assert!(takeover.acquired);
    assert_eq!(takeover.holder_user_id, u2);
    assert_ne!(
        takeover.lease_token.as_ref().unwrap().expose_secret(),
        tok1.as_str()
    );

    // List ordering + truncation + pruning
    let t_list = now + TimeDelta::seconds(240);
    kv_store
        .acquire_edit_lease(
            &ws,
            &r_c,
            &u1,
            &d1.record.device_id,
            s_d1.session_id,
            60,
            t_list,
        )
        .await
        .unwrap();
    kv_store
        .acquire_edit_lease(
            &ws,
            &r_b,
            &u1,
            &d1.record.device_id,
            s_d1.session_id,
            60,
            t_list,
        )
        .await
        .unwrap();
    let page = kv_store
        .list_workspace_edit_leases(&ws, 2, t_list)
        .await
        .unwrap();
    assert!(page.truncated);
    assert_eq!(page.leases.len(), 2);
    assert_eq!(page.leases[0].resource_id, r_a);
    assert_eq!(page.leases[1].resource_id, r_b);

    let pruned = kv_store
        .prune_expired_edit_leases(t_list + TimeDelta::seconds(1000))
        .await
        .unwrap();
    assert!(pruned >= 3);

    // 2. Run ALL 9+ automatic cascade release assertions on live PostgreSQL 16!
    run_all_cascade_release_assertions(&id_store, &policy_store, &kv_store, now).await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn pg_edit_lease_barrier_concurrency_stress_zero_40p01_deadlocks() {
    let pool = connect_live_pg_pool(32).await;
    let id_store = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let policy_store = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv_store = Arc::new(PostgresKeyVaultStore::new(pool.clone()));

    let tag = unique_id("stress194");
    let now = Utc::now();

    let ws_a = WorkspaceId::new(format!("wsa_{tag}")).unwrap();
    let ws_b = WorkspaceId::new(format!("wsb_{tag}")).unwrap();
    let resources: Vec<(WorkspaceId, ResourceId)> = (0..4)
        .map(|i| {
            let ws = if i < 2 { ws_a.clone() } else { ws_b.clone() };
            let res = ResourceId::new(format!("res_{i}_{tag}")).unwrap();
            (ws, res)
        })
        .collect();

    // Provision owner + 4 workers with root identities and 2 devices each
    let owner_uid = UserId::new(format!("usr_own_{tag}")).unwrap();
    id_store
        .create_account(make_store_account(
            owner_uid.as_str(),
            &format!("own_{tag}@t"),
            now,
        ))
        .await
        .unwrap();
    let own_dev = StoreTestDevice::generate(owner_uid.as_str(), &format!("dev_own_{tag}"), now);
    kv_store
        .register_device_key(own_dev.record.clone())
        .await
        .unwrap();
    let own_sess = make_store_session(
        owner_uid.as_str(),
        Some(own_dev.record.device_id.as_str()),
        now,
    );
    id_store
        .create_session(own_sess.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    let own_step_up = make_store_step_up(
        owner_uid.as_str(),
        own_sess.session_id,
        now,
        now + TimeDelta::minutes(10),
        None,
    );
    id_store
        .create_step_up_assertion(own_step_up.clone())
        .await
        .unwrap();
    let own_root_sk = gen_ed25519();
    let (own_root_req, _) =
        make_register_root_req(owner_uid.as_str(), &own_root_sk, &[&own_dev], now);
    kv_store
        .register_account_root_identity(own_root_req)
        .await
        .unwrap();

    for ws in [&ws_a, &ws_b] {
        policy_store
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: None,
                user_id: owner_uid.clone(),
                role: WorkspaceRole::Owner,
                granted_by: owner_uid.clone(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    for (ws, res) in &resources {
        kv_store
            .create_opaque_resource(make_store_resource(
                ws.as_str(),
                res.as_str(),
                owner_uid.as_str(),
                now,
            ))
            .await
            .unwrap();
    }

    let mut worker_users = Vec::new();
    let mut worker_root_sks = Vec::new();
    let mut worker_devices: HashMap<String, Vec<DeviceId>> = HashMap::new();
    let mut worker_device_sessions: HashMap<String, Uuid> = HashMap::new();
    let mut worker_sessions = Vec::new();
    for i in 0..4 {
        let uid = UserId::new(format!("usr_w{i}_{tag}")).unwrap();
        id_store
            .create_account(make_store_account(
                uid.as_str(),
                &format!("w{i}_{tag}@t"),
                now,
            ))
            .await
            .unwrap();
        let mut store_devs = Vec::new();
        let mut dev_ids = Vec::new();
        for j in 0..2 {
            let d = StoreTestDevice::generate(uid.as_str(), &format!("dev_w{i}_{j}_{tag}"), now);
            kv_store
                .register_device_key(d.record.clone())
                .await
                .unwrap();
            let sess = make_store_session(uid.as_str(), Some(d.record.device_id.as_str()), now);
            id_store
                .create_session(sess.clone(), 1, TEST_SESSION_LIMITS)
                .await
                .unwrap();
            worker_device_sessions.insert(d.record.device_id.as_str().to_owned(), sess.session_id);
            worker_sessions.push(sess.session_id);
            dev_ids.push(d.record.device_id.clone());
            store_devs.push(d);
        }
        let w_rsk = gen_ed25519();
        let refs: Vec<&StoreTestDevice> = store_devs.iter().collect();
        let (w_root_req, _) = make_register_root_req(uid.as_str(), &w_rsk, &refs, now);
        kv_store
            .register_account_root_identity(w_root_req)
            .await
            .unwrap();

        for ws in [&ws_a, &ws_b] {
            policy_store
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: ws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role: WorkspaceRole::Editor,
                    granted_by: owner_uid.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        worker_devices.insert(uid.as_str().to_owned(), dev_ids);
        worker_root_sks.push(w_rsk);
        worker_users.push(uid);
    }

    // Seed genesis authority on ws_a with owner + all 4 workers
    let mut members_raw: Vec<(&str, WorkspaceAuthorityRole, &Ed25519SigningKey)> = vec![(
        owner_uid.as_str(),
        WorkspaceAuthorityRole::Owner,
        &own_root_sk,
    )];
    for (u, rsk) in worker_users.iter().zip(worker_root_sks.iter()) {
        members_raw.push((u.as_str(), WorkspaceAuthorityRole::Editor, rsk));
    }
    let (auth_gen_req, auth_gen_hash) = make_append_authority_req(
        ws_a.as_str(),
        1,
        [0u8; 32],
        owner_uid.as_str(),
        &own_root_sk,
        &members_raw,
        now,
    );
    policy_store
        .append_workspace_authority_statement(auth_gen_req)
        .await
        .unwrap();

    // Pre-seed active leases across all 4 resources so revocations & cascades contend on live rows!
    for (idx, (ws, res)) in resources.iter().enumerate() {
        let u = &worker_users[idx % worker_users.len()];
        let d = &worker_devices[u.as_str()][0];
        let sid = worker_device_sessions[d.as_str()];
        kv_store
            .acquire_edit_lease(ws, res, u, d, sid, 120, now)
            .await
            .unwrap();
    }

    // Build seq 2 authority request before spawning concurrent tasks
    let (auth_seq2_req, _) = make_append_authority_req(
        ws_a.as_str(),
        2,
        auth_gen_hash,
        owner_uid.as_str(),
        &own_root_sk,
        &[
            (
                owner_uid.as_str(),
                WorkspaceAuthorityRole::Owner,
                &own_root_sk,
            ),
            (
                worker_users[0].as_str(),
                WorkspaceAuthorityRole::Editor,
                &worker_root_sks[0],
            ),
            (
                worker_users[1].as_str(),
                WorkspaceAuthorityRole::Editor,
                &worker_root_sks[1],
            ),
            (
                worker_users[2].as_str(),
                WorkspaceAuthorityRole::Viewer,
                &worker_root_sks[2],
            ),
        ],
        now,
    );

    // Launch 18 synchronized concurrent tasks racing ALL edit-lease & cascade paths!
    let barrier = Arc::new(Barrier::new(18));
    let mut handles = Vec::with_capacity(18);

    // 8 tasks hammering acquire_edit_lease across overlapping resources/users/devices (10 rounds each)
    for t in 0..8usize {
        let b = Arc::clone(&barrier);
        let kv = Arc::clone(&kv_store);
        let res_list = resources.clone();
        let u = worker_users[t % worker_users.len()].clone();
        let d = worker_devices[u.as_str()][(t / 4) % 2].clone();
        let sid = worker_device_sessions[d.as_str()];
        handles.push(tokio::spawn(async move {
            b.wait().await;
            for round in 0..10i64 {
                let (ws, res) = &res_list[(t + usize::try_from(round).unwrap()) % res_list.len()];
                let r = kv
                    .acquire_edit_lease(ws, res, &u, &d, sid, 60, now + TimeDelta::seconds(round))
                    .await;
                assert_no_pg_deadlock(&r, "concurrent acquire_edit_lease");
            }
        }));
    }

    // 4 tasks racing release_edit_lease (both self and Owner force-release with step-up)
    for t in 0..4usize {
        let b = Arc::clone(&barrier);
        let kv = Arc::clone(&kv_store);
        let (ws, res) = resources[t % resources.len()].clone();
        let force = t % 2 == 1;
        let (u, d, sid, su) = if force {
            (
                owner_uid.clone(),
                own_dev.record.device_id.clone(),
                own_sess.session_id,
                Some(own_step_up.assertion_id),
            )
        } else {
            let wu = worker_users[t % worker_users.len()].clone();
            let wd = worker_devices[wu.as_str()][0].clone();
            let wsid = worker_device_sessions[wd.as_str()];
            (wu, wd, wsid, None)
        };
        handles.push(tokio::spawn(async move {
            b.wait().await;
            for round in 0..8i64 {
                let r = kv
                    .release_edit_lease(
                        &ws,
                        &res,
                        &u,
                        &d,
                        sid,
                        force,
                        su,
                        now + TimeDelta::seconds(round),
                    )
                    .await;
                assert_no_pg_deadlock(&r, "concurrent release_edit_lease");
            }
        }));
    }

    // 1 task racing opportunistic prune_expired_edit_leases
    {
        let b = Arc::clone(&barrier);
        let kv = Arc::clone(&kv_store);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            for round in 0..8i64 {
                let r = kv
                    .prune_expired_edit_leases(now + TimeDelta::seconds(round))
                    .await;
                assert_no_pg_deadlock(&r, "concurrent prune_expired_edit_leases");
            }
        }));
    }

    // 1 task revoking device worker_users[0]'s dev_0
    let revoked_dev_0 = worker_devices[worker_users[0].as_str()][0].clone();
    {
        let b = Arc::clone(&barrier);
        let kv = Arc::clone(&kv_store);
        let dev = revoked_dev_0.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let r = kv.revoke_device_key(&dev, now).await;
            assert_no_pg_deadlock(&r, "concurrent revoke_device_key");
        }));
    }

    // 1 task revoking account worker_users[1] and all keys
    let revoked_acct_1 = worker_users[1].clone();
    {
        let b = Arc::clone(&barrier);
        let kv = Arc::clone(&kv_store);
        let u = revoked_acct_1.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let r = kv.revoke_account_and_all_keys(&u, now).await;
            assert_no_pg_deadlock(&r, "concurrent revoke_account_and_all_keys");
        }));
    }

    // 1 task suspending account worker_users[2]
    let suspended_acct_2 = worker_users[2].clone();
    {
        let b = Arc::clone(&barrier);
        let id = Arc::clone(&id_store);
        let u = suspended_acct_2.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let r = id
                .set_account_status(&u, AccountStatus::Suspended, now)
                .await;
            assert_no_pg_deadlock(&r, "concurrent set_account_status(Suspended)");
        }));
    }

    // 1 task revoking sessions (logout)
    {
        let b = Arc::clone(&barrier);
        let id = Arc::clone(&id_store);
        let sids = worker_sessions.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            for sid in sids {
                let r = id.revoke_session(sid, now).await;
                assert_no_pg_deadlock(&r, "concurrent revoke_session");
            }
        }));
    }

    // 1 task appending workspace authority statement removing worker_users[3] & downgrading worker_users[2]
    {
        let b = Arc::clone(&barrier);
        let pol = Arc::clone(&policy_store);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let r = pol
                .append_workspace_authority_statement(auth_seq2_req)
                .await;
            assert_no_pg_deadlock(&r, "concurrent append_workspace_authority_statement");
        }));
    }

    for h in handles {
        h.await.expect("concurrent stress task did not panic");
    }

    // Post-state strict invariants:
    // ZERO active leases may remain for revoked_dev_0, revoked_acct_1, suspended_acct_2,
    // or ANY logged-out worker session!
    let forbidden_users: BTreeSet<&str> = [revoked_acct_1.as_str(), suspended_acct_2.as_str()]
        .into_iter()
        .collect();
    for ws in [&ws_a, &ws_b] {
        let page = kv_store
            .list_workspace_edit_leases(ws, 500, now)
            .await
            .unwrap();
        for lease in page.leases {
            assert_ne!(
                lease.holder_device_id, revoked_dev_0,
                "revoked device still holds active lease after concurrency race"
            );
            assert!(
                !forbidden_users.contains(lease.holder_user_id.as_str()),
                "revoked/suspended account {} still holds active lease after concurrency race",
                lease.holder_user_id
            );
            assert!(
                !worker_device_sessions.contains_key(lease.holder_device_id.as_str()),
                "logged-out worker device {} still holds zombie lease after concurrency race",
                lease.holder_device_id
            );
        }
    }
}

// ===========================================================================
// PART C: Deterministic TOCTOU Regression Parity (InMemory + Live PG 16)
//         & InMemory Concurrent Barrier Stress Test
// ===========================================================================

/// Deterministic store-level TOCTOU parity suite executed on BOTH `InMemory*` and
/// `Postgres*` triples. Verifies that `acquire_edit_lease` and `release_edit_lease`
/// fail closed inside the write lock/transaction with zero zombie rows.
async fn run_edit_lease_toctou_parity_assertions(
    id_store: &dyn IdentityStore,
    policy_store: &dyn PolicyStore,
    kv_store: &dyn KeyVaultStore,
    now: DateTime<Utc>,
) {
    let tag = unique_id("toctou");
    let ws = WorkspaceId::new(format!("ws_{tag}")).unwrap();
    let res = ResourceId::new(format!("res_{tag}")).unwrap();
    let res_other = ResourceId::new(format!("res_other_{tag}")).unwrap();
    let res_missing = ResourceId::new(format!("res_missing_{tag}")).unwrap();

    let owner_uid = UserId::new(format!("usr_own_{tag}")).unwrap();
    let admin_uid = UserId::new(format!("usr_adm_{tag}")).unwrap();
    let alice_uid = UserId::new(format!("usr_ali_{tag}")).unwrap();
    let bob_uid = UserId::new(format!("usr_bob_{tag}")).unwrap();

    for (uid, uname) in [
        (&owner_uid, format!("own_{tag}@veil.test")),
        (&admin_uid, format!("adm_{tag}@veil.test")),
        (&alice_uid, format!("ali_{tag}@veil.test")),
        (&bob_uid, format!("bob_{tag}@veil.test")),
    ] {
        id_store
            .create_account(make_store_account(uid.as_str(), &uname, now))
            .await
            .unwrap();
    }

    for r in [&res, &res_other] {
        kv_store
            .create_opaque_resource(make_store_resource(
                ws.as_str(),
                r.as_str(),
                owner_uid.as_str(),
                now,
            ))
            .await
            .unwrap();
    }

    let own_dev = StoreTestDevice::generate(owner_uid.as_str(), &format!("dev_own_{tag}"), now);
    let adm_dev = StoreTestDevice::generate(admin_uid.as_str(), &format!("dev_adm_{tag}"), now);
    let ali_d1 = StoreTestDevice::generate(alice_uid.as_str(), &format!("dev_ali1_{tag}"), now);
    let ali_d2 = StoreTestDevice::generate(alice_uid.as_str(), &format!("dev_ali2_{tag}"), now);
    let bob_dev = StoreTestDevice::generate(bob_uid.as_str(), &format!("dev_bob_{tag}"), now);
    for d in [&own_dev, &adm_dev, &ali_d1, &ali_d2, &bob_dev] {
        kv_store
            .register_device_key(d.record.clone())
            .await
            .unwrap();
    }

    let own_sess = make_store_session(
        owner_uid.as_str(),
        Some(own_dev.record.device_id.as_str()),
        now,
    );
    let adm_sess = make_store_session(
        admin_uid.as_str(),
        Some(adm_dev.record.device_id.as_str()),
        now,
    );
    let ali_sess = make_store_session(
        alice_uid.as_str(),
        Some(ali_d1.record.device_id.as_str()),
        now,
    );
    let bob_sess = make_store_session(
        bob_uid.as_str(),
        Some(bob_dev.record.device_id.as_str()),
        now,
    );
    for s in [&own_sess, &adm_sess, &ali_sess, &bob_sess] {
        id_store
            .create_session(s.clone(), 1, TEST_SESSION_LIMITS)
            .await
            .unwrap();
    }

    for (uid, role) in [
        (&owner_uid, WorkspaceRole::Owner),
        (&admin_uid, WorkspaceRole::Admin),
        (&alice_uid, WorkspaceRole::Editor),
        (&bob_uid, WorkspaceRole::Editor),
    ] {
        policy_store
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: None,
                user_id: uid.clone(),
                role,
                granted_by: owner_uid.clone(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    // 1. Revoked session -> SessionRevoked (401), zero zombie rows
    let ali_rev_sess = make_store_session(
        alice_uid.as_str(),
        Some(ali_d1.record.device_id.as_str()),
        now,
    );
    id_store
        .create_session(ali_rev_sess.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    id_store
        .revoke_session(ali_rev_sess.session_id, now)
        .await
        .unwrap();
    let err = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_rev_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ServerError::SessionRevoked), "got: {err:?}");
    assert!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .is_none(),
        "revoked session must leave 0 zombie rows"
    );

    // 2. Expired session (exact boundary access_expires_at == now) -> SessionExpired (401), 0 rows
    let mut ali_exp_sess = make_store_session(
        alice_uid.as_str(),
        Some(ali_d1.record.device_id.as_str()),
        now,
    );
    ali_exp_sess.access_expires_at = now;
    id_store
        .create_session(ali_exp_sess.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    let err = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_exp_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ServerError::SessionExpired), "got: {err:?}");
    assert!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .is_none()
    );

    // 3. Session user mismatch -> SessionInvalid (401), 0 rows
    let err = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            bob_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ServerError::SessionInvalid), "got: {err:?}");
    assert!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .is_none()
    );

    // 4. Session device mismatch (bound to ali_d1, presenting ali_d2) & unbound session -> 403
    let err = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d2.record.device_id,
            ali_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ServerError::DpopSessionDeviceMismatch),
        "got: {err:?}"
    );
    let ali_unbound_sess = make_store_session(alice_uid.as_str(), None, now);
    id_store
        .create_session(ali_unbound_sess.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    let err = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_unbound_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ServerError::DpopSessionDeviceMismatch),
        "got: {err:?}"
    );
    assert!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .is_none()
    );

    // 5. Removed workspace role -> PolicyDenied(NO_ROLE_ASSIGNMENT) (403) BEFORE 404, 0 rows
    policy_store
        .revoke_role_assignment(&ws, None, &alice_uid, now)
        .await
        .unwrap();
    let err = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ServerError::PolicyDenied {
                code: "NO_ROLE_ASSIGNMENT",
                ..
            }
        ),
        "got: {err:?}"
    );
    let err_403_before_404 = kv_store
        .acquire_edit_lease(
            &ws,
            &res_missing,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_403_before_404,
            ServerError::PolicyDenied {
                code: "NO_ROLE_ASSIGNMENT",
                ..
            }
        ),
        "must preserve 403-before-404 zero existence oracle, got: {err_403_before_404:?}"
    );
    assert!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .is_none()
    );

    // 6. Resource-scoped Editor with NO workspace role -> ALLOWED!
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: Some(res.clone()),
            user_id: alice_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let acq = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    assert!(
        acq.acquired,
        "resource-scoped Editor with no ws role must succeed"
    );
    kv_store
        .release_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            false,
            None,
            now,
        )
        .await
        .unwrap();

    // 7. Workspace Viewer + resource-scoped Editor -> ALLOWED on `res`, DENIED on `res_other`!
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: alice_uid.clone(),
            role: WorkspaceRole::Viewer,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let acq = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    assert!(
        acq.acquired,
        "ws Viewer + resource Editor must succeed on res"
    );
    kv_store
        .release_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            false,
            None,
            now,
        )
        .await
        .unwrap();

    // Downgraded to Viewer via upsert_role_assignment -> PolicyDenied(ROLE_INSUFFICIENT) on res_other
    let err = kv_store
        .acquire_edit_lease(
            &ws,
            &res_other,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ServerError::PolicyDenied {
                code: "ROLE_INSUFFICIENT",
                ..
            }
        ),
        "got: {err:?}"
    );
    assert!(
        kv_store
            .get_edit_lease(&ws, &res_other, now)
            .await
            .unwrap()
            .is_none()
    );

    // 8. Workspace Editor + resource Viewer -> ALLOWED (matches resolve_effective_role .max())!
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: alice_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: Some(res.clone()),
            user_id: alice_uid.clone(),
            role: WorkspaceRole::Viewer,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let acq = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    assert!(acq.acquired, "ws Editor + resource Viewer must succeed");
    kv_store
        .release_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            false,
            None,
            now,
        )
        .await
        .unwrap();

    // 9. Downgraded to Viewer via append_workspace_authority_statement -> ROLE_INSUFFICIENT (403)
    let own_rsk = gen_ed25519();
    let adm_rsk = gen_ed25519();
    let ali_rsk = gen_ed25519();
    let bob_rsk = gen_ed25519();
    for (uid, rsk, devs) in [
        (owner_uid.as_str(), &own_rsk, vec![&own_dev]),
        (admin_uid.as_str(), &adm_rsk, vec![&adm_dev]),
        (alice_uid.as_str(), &ali_rsk, vec![&ali_d1, &ali_d2]),
        (bob_uid.as_str(), &bob_rsk, vec![&bob_dev]),
    ] {
        let (req, _) = make_register_root_req(uid, rsk, &devs, now);
        kv_store.register_account_root_identity(req).await.unwrap();
    }
    let (auth_gen, auth_gen_hash) = make_append_authority_req(
        ws.as_str(),
        1,
        [0u8; 32],
        owner_uid.as_str(),
        &own_rsk,
        &[
            (owner_uid.as_str(), WorkspaceAuthorityRole::Owner, &own_rsk),
            (admin_uid.as_str(), WorkspaceAuthorityRole::Admin, &adm_rsk),
            (alice_uid.as_str(), WorkspaceAuthorityRole::Editor, &ali_rsk),
            (bob_uid.as_str(), WorkspaceAuthorityRole::Editor, &bob_rsk),
        ],
        now,
    );
    policy_store
        .append_workspace_authority_statement(auth_gen)
        .await
        .unwrap();
    let (auth_down, _) = make_append_authority_req(
        ws.as_str(),
        2,
        auth_gen_hash,
        owner_uid.as_str(),
        &own_rsk,
        &[
            (owner_uid.as_str(), WorkspaceAuthorityRole::Owner, &own_rsk),
            (admin_uid.as_str(), WorkspaceAuthorityRole::Admin, &adm_rsk),
            (alice_uid.as_str(), WorkspaceAuthorityRole::Viewer, &ali_rsk),
            (bob_uid.as_str(), WorkspaceAuthorityRole::Editor, &bob_rsk),
        ],
        now,
    );
    policy_store
        .append_workspace_authority_statement(auth_down)
        .await
        .unwrap();
    let err = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &alice_uid,
            &ali_d1.record.device_id,
            ali_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ServerError::PolicyDenied {
                code: "ROLE_INSUFFICIENT",
                ..
            }
        ),
        "authority Viewer downgrade must reject acquire_edit_lease, got: {err:?}"
    );
    assert!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .is_none()
    );

    // 10. release_edit_lease(force=true) TOCTOU guards: target Bob's lease must remain intact
    //     on EVERY rejected force-release!
    let bob_acq = kv_store
        .acquire_edit_lease(
            &ws,
            &res,
            &bob_uid,
            &bob_dev.record.device_id,
            bob_sess.session_id,
            120,
            now,
        )
        .await
        .unwrap();
    assert!(bob_acq.acquired);

    let adm_su_valid = make_store_step_up(
        admin_uid.as_str(),
        adm_sess.session_id,
        now,
        now + TimeDelta::minutes(5),
        None,
    );
    let adm_su_revoked = make_store_step_up(
        admin_uid.as_str(),
        adm_sess.session_id,
        now,
        now + TimeDelta::minutes(5),
        Some(now),
    );
    let adm_su_expired = make_store_step_up(
        admin_uid.as_str(),
        adm_sess.session_id,
        now - TimeDelta::minutes(5),
        now,
        None,
    );
    for su in [&adm_su_valid, &adm_su_revoked, &adm_su_expired] {
        id_store.create_step_up_assertion(su.clone()).await.unwrap();
    }

    // 10a. force=true with step_up_assertion_id=None -> TotpStepUpInvalid (403)
    let err = kv_store
        .release_edit_lease(
            &ws,
            &res,
            &admin_uid,
            &adm_dev.record.device_id,
            adm_sess.session_id,
            true,
            None,
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ServerError::TotpStepUpInvalid),
        "got: {err:?}"
    );
    assert_eq!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .unwrap()
            .holder_user_id,
        bob_uid
    );

    // 10b. force=true with revoked step-up -> TotpStepUpInvalid (403)
    let err = kv_store
        .release_edit_lease(
            &ws,
            &res,
            &admin_uid,
            &adm_dev.record.device_id,
            adm_sess.session_id,
            true,
            Some(adm_su_revoked.assertion_id),
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ServerError::TotpStepUpInvalid),
        "got: {err:?}"
    );
    assert_eq!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .unwrap()
            .holder_user_id,
        bob_uid
    );

    // 10c. force=true with expired step-up -> TotpStepUpExpired (403)
    let err = kv_store
        .release_edit_lease(
            &ws,
            &res,
            &admin_uid,
            &adm_dev.record.device_id,
            adm_sess.session_id,
            true,
            Some(adm_su_expired.assertion_id),
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ServerError::TotpStepUpExpired),
        "got: {err:?}"
    );
    assert_eq!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .unwrap()
            .holder_user_id,
        bob_uid
    );

    // 10d. force=true after demoting Admin to Editor (and even with resource-only Admin!) -> ROLE_INSUFFICIENT
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: admin_uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: Some(res.clone()),
            user_id: admin_uid.clone(),
            role: WorkspaceRole::Admin,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let err = kv_store
        .release_edit_lease(
            &ws,
            &res,
            &admin_uid,
            &adm_dev.record.device_id,
            adm_sess.session_id,
            true,
            Some(adm_su_valid.assertion_id),
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ServerError::PolicyDenied {
                code: "ROLE_INSUFFICIENT",
                ..
            }
        ),
        "resource-only Admin must NOT force-release, got: {err:?}"
    );
    assert_eq!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .unwrap()
            .holder_user_id,
        bob_uid
    );

    // 10e. force=true after revoking Admin role completely -> NO_ROLE_ASSIGNMENT
    policy_store
        .revoke_role_assignment(&ws, None, &admin_uid, now)
        .await
        .unwrap();
    let err = kv_store
        .release_edit_lease(
            &ws,
            &res,
            &admin_uid,
            &adm_dev.record.device_id,
            adm_sess.session_id,
            true,
            Some(adm_su_valid.assertion_id),
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ServerError::PolicyDenied {
                code: "NO_ROLE_ASSIGNMENT",
                ..
            }
        ),
        "got: {err:?}"
    );
    assert_eq!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .unwrap()
            .holder_user_id,
        bob_uid
    );

    // 10f. Restore Admin workspace role, then revoke Admin session -> SessionRevoked (401)
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: admin_uid.clone(),
            role: WorkspaceRole::Admin,
            granted_by: owner_uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    id_store
        .revoke_session(adm_sess.session_id, now)
        .await
        .unwrap();
    let err = kv_store
        .release_edit_lease(
            &ws,
            &res,
            &admin_uid,
            &adm_dev.record.device_id,
            adm_sess.session_id,
            true,
            Some(adm_su_valid.assertion_id),
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ServerError::SessionRevoked), "got: {err:?}");
    assert_eq!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .unwrap()
            .holder_user_id,
        bob_uid
    );

    // 10g. Active workspace Admin with fresh session + fresh step-up -> succeeds!
    let adm_sess_2 = make_store_session(
        admin_uid.as_str(),
        Some(adm_dev.record.device_id.as_str()),
        now,
    );
    id_store
        .create_session(adm_sess_2.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    let adm_su_2 = make_store_step_up(
        admin_uid.as_str(),
        adm_sess_2.session_id,
        now,
        now + TimeDelta::minutes(5),
        None,
    );
    id_store
        .create_step_up_assertion(adm_su_2.clone())
        .await
        .unwrap();
    let rel = kv_store
        .release_edit_lease(
            &ws,
            &res,
            &admin_uid,
            &adm_dev.record.device_id,
            adm_sess_2.session_id,
            true,
            Some(adm_su_2.assertion_id),
            now,
        )
        .await
        .unwrap();
    assert!(rel.released);
    assert_eq!(rel.previous_holder_user_id, Some(bob_uid));
    assert!(
        kv_store
            .get_edit_lease(&ws, &res, now)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn edit_lease_toctou_in_tx_guards_in_memory() {
    let now = Utc.with_ymd_and_hms(2026, 7, 2, 12, 0, 0).unwrap();
    let (id_store, policy_store, kv_store) =
        InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
    run_edit_lease_toctou_parity_assertions(&id_store, &policy_store, &kv_store, now).await;
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn pg_edit_lease_toctou_in_tx_guards_parity() {
    let pool = connect_live_pg_pool(8).await;
    let id_store = PostgresIdentityStore::new(pool.clone());
    let policy_store = PostgresPolicyStore::new(pool.clone());
    let kv_store = PostgresKeyVaultStore::new(pool.clone());
    let now = Utc::now();
    run_edit_lease_toctou_parity_assertions(&id_store, &policy_store, &kv_store, now).await;
}

#[tokio::test]
async fn edit_lease_in_memory_concurrent_toctou_barrier_stress() {
    let server = Arc::new(EditLeaseTestServer::spawn(true, 1000).await);
    let now = server.clock.now();
    let ws_plain = "ws_mem_toctou_plain";
    let ws_signed = "ws_mem_toctou_signed";

    let owner = Arc::new(
        server
            .provision_actor("own_mem@veil.test", "OwnMem!Pass194", true, "dev_own_mem")
            .await,
    );
    let alice_logout = Arc::new(
        server
            .provision_actor("ali_lo@veil.test", "AliLo!Pass194", false, "dev_ali_lo")
            .await,
    );
    let alice_dev = Arc::new(
        server
            .provision_actor("ali_dv@veil.test", "AliDv!Pass194", false, "dev_ali_dv")
            .await,
    );
    let alice_role = Arc::new(
        server
            .provision_actor("ali_rl@veil.test", "AliRl!Pass194", false, "dev_ali_rl")
            .await,
    );
    let alice_auth = Arc::new(
        server
            .provision_actor("ali_au@veil.test", "AliAu!Pass194", false, "dev_ali_au")
            .await,
    );
    let bob = Arc::new(
        server
            .provision_actor("bob_mem@veil.test", "BobMem!Pass194", false, "dev_bob_mem")
            .await,
    );

    server
        .grant_role(ws_plain, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    server
        .grant_role(ws_signed, None, &owner.user_id, WorkspaceRole::Owner)
        .await;
    for actor in [&alice_logout, &alice_dev, &alice_role, &bob] {
        server
            .grant_role(ws_plain, None, &actor.user_id, WorkspaceRole::Editor)
            .await;
    }

    // Register root identities + genesis authority on ws_signed so we can race
    // append_workspace_authority_statement Viewer downgrade concurrently with ws_plain revocations!
    let own_rsk = gen_ed25519();
    let ali_au_rsk = gen_ed25519();
    let bob_rsk = gen_ed25519();
    let own_dev_rec = server
        .key_vault
        .find_device_key(&DeviceId::new(&owner.device.device_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    let ali_au_dev_rec = server
        .key_vault
        .find_device_key(&DeviceId::new(&alice_auth.device.device_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    let bob_dev_rec = server
        .key_vault
        .find_device_key(&DeviceId::new(&bob.device.device_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    let own_std = StoreTestDevice {
        record: own_dev_rec,
    };
    let ali_au_std = StoreTestDevice {
        record: ali_au_dev_rec,
    };
    let bob_std = StoreTestDevice {
        record: bob_dev_rec,
    };
    for (uid, rsk, std_dev) in [
        (&owner.user_id, &own_rsk, &own_std),
        (&alice_auth.user_id, &ali_au_rsk, &ali_au_std),
        (&bob.user_id, &bob_rsk, &bob_std),
    ] {
        let (root_req, _) = make_register_root_req(uid, rsk, &[std_dev], now);
        server
            .key_vault
            .register_account_root_identity(root_req)
            .await
            .unwrap();
    }

    let (auth_gen, auth_gen_hash) = make_append_authority_req(
        ws_signed,
        1,
        [0u8; 32],
        &owner.user_id,
        &own_rsk,
        &[
            (&owner.user_id, WorkspaceAuthorityRole::Owner, &own_rsk),
            (
                &alice_auth.user_id,
                WorkspaceAuthorityRole::Editor,
                &ali_au_rsk,
            ),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &bob_rsk),
        ],
        now,
    );
    server
        .policy_store
        .append_workspace_authority_statement(auth_gen)
        .await
        .unwrap();

    let (auth_down_req, _) = make_append_authority_req(
        ws_signed,
        2,
        auth_gen_hash,
        &owner.user_id,
        &own_rsk,
        &[
            (&owner.user_id, WorkspaceAuthorityRole::Owner, &own_rsk),
            (
                &alice_auth.user_id,
                WorkspaceAuthorityRole::Viewer,
                &ali_au_rsk,
            ),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &bob_rsk),
        ],
        now,
    );

    let plain_resources: Vec<String> = (0..6).map(|i| format!("res_mp_{i:02}")).collect();
    for (idx, res) in plain_resources.iter().enumerate() {
        server.seed_resource(ws_plain, res).await;
        let holder = match idx % 3 {
            0 => &alice_logout,
            1 => &alice_dev,
            _ => &alice_role,
        };
        let path = format!("/v1/workspaces/{ws_plain}/resources/{res}/edit-lease");
        let (st, _, _) = server
            .dpop_request(
                Method::POST,
                &path,
                &holder.access_token,
                &holder.device,
                None,
                br#"{"ttl_secs":120}"#.to_vec(),
                Some("application/json"),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }

    let signed_resources: Vec<String> = (0..4).map(|i| format!("res_ms_{i:02}")).collect();
    for res in &signed_resources {
        server.seed_resource(ws_signed, res).await;
        let path = format!("/v1/workspaces/{ws_signed}/resources/{res}/edit-lease");
        let (st, _, _) = server
            .dpop_request(
                Method::POST,
                &path,
                &alice_auth.access_token,
                &alice_auth.device,
                None,
                br#"{"ttl_secs":120}"#.to_vec(),
                Some("application/json"),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }

    // 14 concurrent tasks: 10 acquire/renew racers + 4 concurrent revocation/logout/downgrade tasks
    let barrier = Arc::new(Barrier::new(14));
    let mut handles = Vec::with_capacity(14);

    let racer_configs: Vec<(Arc<TestActor>, &'static str, Vec<String>)> = vec![
        (Arc::clone(&alice_logout), ws_plain, plain_resources.clone()),
        (Arc::clone(&alice_dev), ws_plain, plain_resources.clone()),
        (Arc::clone(&alice_role), ws_plain, plain_resources.clone()),
        (Arc::clone(&alice_auth), ws_signed, signed_resources.clone()),
        (Arc::clone(&bob), ws_plain, plain_resources.clone()),
    ];
    for task_idx in 0..10usize {
        let b = Arc::clone(&barrier);
        let srv = Arc::clone(&server);
        let (actor, ws_target, res_list) = racer_configs[task_idx % racer_configs.len()].clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            for round in 0..3usize {
                for r_idx in 0..res_list.len() {
                    let res = if (task_idx + round) % 2 == 1 {
                        &res_list[res_list.len() - 1 - r_idx]
                    } else {
                        &res_list[r_idx]
                    };
                    let path = format!("/v1/workspaces/{ws_target}/resources/{res}/edit-lease");
                    let (st, body, _) = srv
                        .dpop_request(
                            Method::POST,
                            &path,
                            &actor.access_token,
                            &actor.device,
                            None,
                            br#"{"ttl_secs":120}"#.to_vec(),
                            Some("application/json"),
                        )
                        .await;
                    assert!(
                        matches!(
                            st,
                            StatusCode::OK | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                        ),
                        "unexpected status {st} in InMemory renew task {task_idx}: {body}"
                    );
                }
            }
        }));
    }

    // Task 11: POST /v1/auth/logout for alice_logout
    {
        let b = Arc::clone(&barrier);
        let srv = Arc::clone(&server);
        let actor = Arc::clone(&alice_logout);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let resp = srv
                .client
                .post(srv.url("/v1/auth/logout"))
                .bearer_auth(&actor.access_token)
                .json(&json!({ "refresh_token": actor.refresh_token }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        }));
    }

    // Task 12: POST /v1/devices/{dev}/revoke for alice_dev
    {
        let b = Arc::clone(&barrier);
        let srv = Arc::clone(&server);
        let actor = Arc::clone(&alice_dev);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let path = format!("/v1/devices/{}/revoke", actor.device.device_id);
            let (st, body, _) = srv
                .dpop_request(
                    Method::POST,
                    &path,
                    &actor.access_token,
                    &actor.device,
                    Some(&actor.step_up_token),
                    Vec::new(),
                    None,
                )
                .await;
            assert_eq!(st, StatusCode::OK, "device revoke failed: {body}");
        }));
    }

    // Task 13: POST /v1/policies/{ws_plain}/roles/revoke for alice_role
    {
        let b = Arc::clone(&barrier);
        let srv = Arc::clone(&server);
        let own = Arc::clone(&owner);
        let target_uid = alice_role.user_id.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let path = format!("/v1/policies/{ws_plain}/roles/revoke");
            let (st, body, _) = srv
                .dpop_request(
                    Method::POST,
                    &path,
                    &own.access_token,
                    &own.device,
                    Some(&own.step_up_token),
                    json!({ "user_id": target_uid }).to_string().into_bytes(),
                    Some("application/json"),
                )
                .await;
            assert_eq!(st, StatusCode::OK, "role revoke failed: {body}");
        }));
    }

    // Task 14: append_workspace_authority_statement Viewer downgrade for alice_auth on ws_signed
    {
        let b = Arc::clone(&barrier);
        let srv = Arc::clone(&server);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            srv.policy_store
                .append_workspace_authority_statement(auth_down_req)
                .await
                .unwrap();
        }));
    }

    for h in handles {
        h.await.expect("InMemory TOCTOU stress task did not panic");
    }

    // Post-race strict invariant: ZERO zombie leases held by any revoked/logged-out/downgraded actor!
    let forbidden_users: BTreeSet<&str> = [
        alice_logout.user_id.as_str(),
        alice_dev.user_id.as_str(),
        alice_role.user_id.as_str(),
        alice_auth.user_id.as_str(),
    ]
    .into_iter()
    .collect();
    for ws_check in [ws_plain, ws_signed] {
        let page = server
            .key_vault
            .list_workspace_edit_leases(&WorkspaceId::new(ws_check).unwrap(), 500, now)
            .await
            .unwrap();
        for lease in page.leases {
            assert!(
                !forbidden_users.contains(lease.holder_user_id.as_str()),
                "InMemory TOCTOU invariant violated in {ws_check}: revoked/logged-out/downgraded user {} still holds zombie lease on {}",
                lease.holder_user_id,
                lease.resource_id
            );
        }
    }
}

// ===========================================================================
// PART D: Round-1 Review Regression Tests (M-1, M-2, M-3, 4 KiB DPoP Cap)
// ===========================================================================

#[tokio::test]
async fn round1_in_memory_m1_m2_m3_sibling_session_eviction_abac_filter_and_4kib_dpop_cap() {
    use veil_server::policy::{AbacCondition, AbacEffect, AbacRule, PolicyAction};

    let server = EditLeaseTestServer::spawn(true, 100).await;
    let now = server.clock.now();

    // --- M-1 & M-2 (Store-level exact verification on linked InMemory stores) ---
    let alice_uid = UserId::new(unique_id("usr_r1_m12")).unwrap();
    server
        .identity_store
        .create_account(make_store_account(
            alice_uid.as_str(),
            "r1_m12@veil.test",
            now,
        ))
        .await
        .unwrap();
    let dev1 = StoreTestDevice::generate(alice_uid.as_str(), &unique_id("dev_r1_1"), now);
    let dev2 = StoreTestDevice::generate(alice_uid.as_str(), &unique_id("dev_r1_2"), now);
    server
        .key_vault
        .register_device_key(dev1.record.clone())
        .await
        .unwrap();
    server
        .key_vault
        .register_device_key(dev2.record.clone())
        .await
        .unwrap();

    let ws_m12 = WorkspaceId::new(unique_id("ws_r1_m12")).unwrap();
    let res1 = ResourceId::new("res_r1_doc_1").unwrap();
    let res2 = ResourceId::new("res_r1_doc_2").unwrap();
    server
        .key_vault
        .create_opaque_resource(make_store_resource(
            ws_m12.as_str(),
            res1.as_str(),
            alice_uid.as_str(),
            now,
        ))
        .await
        .unwrap();
    server
        .key_vault
        .create_opaque_resource(make_store_resource(
            ws_m12.as_str(),
            res2.as_str(),
            alice_uid.as_str(),
            now,
        ))
        .await
        .unwrap();
    server
        .grant_role(
            ws_m12.as_str(),
            None,
            alice_uid.as_str(),
            WorkspaceRole::Editor,
        )
        .await;

    // M-1: Two active sessions bound to the SAME `(alice, dev1)`.
    let s1 = make_store_session(
        alice_uid.as_str(),
        Some(dev1.record.device_id.as_str()),
        now,
    );
    let s2 = make_store_session(
        alice_uid.as_str(),
        Some(dev1.record.device_id.as_str()),
        now + TimeDelta::seconds(1),
    );
    server
        .identity_store
        .create_session(s1.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    server
        .identity_store
        .create_session(s2.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();

    let acq1 = server
        .key_vault
        .acquire_edit_lease(
            &ws_m12,
            &res1,
            &alice_uid,
            &dev1.record.device_id,
            s1.session_id,
            120,
            now + TimeDelta::seconds(2),
        )
        .await
        .unwrap();
    assert!(acq1.acquired);

    // Revoking `s1` MUST preserve `res1`'s lease because `s2` is still active on `(alice, dev1)`.
    server
        .identity_store
        .revoke_session(s1.session_id, now + TimeDelta::seconds(3))
        .await
        .unwrap();
    assert!(
        server
            .key_vault
            .get_edit_lease(&ws_m12, &res1, now + TimeDelta::seconds(3))
            .await
            .unwrap()
            .is_some(),
        "M-1: revoking one session must NOT delete edit leases while another active session exists on the same device"
    );

    // Revoking the final active session `s2` MUST cascade-delete `res1`'s lease.
    server
        .identity_store
        .revoke_session(s2.session_id, now + TimeDelta::seconds(4))
        .await
        .unwrap();
    assert!(
        server
            .key_vault
            .get_edit_lease(&ws_m12, &res1, now + TimeDelta::seconds(4))
            .await
            .unwrap()
            .is_none(),
        "M-1: revoking the last active session on (user, device) must cascade-release its edit leases"
    );

    // M-2: Evicting oldest active session via `max_active_per_user = 2` cascade-releases
    // evicted device's leases ONLY when that device has no remaining active session.
    let evict_limits = SessionCreationLimits {
        max_active_per_user: 2,
        max_retained_per_user: 8,
    };
    let s_d1 = make_store_session(
        alice_uid.as_str(),
        Some(dev1.record.device_id.as_str()),
        now + TimeDelta::seconds(10),
    );
    let s_d2 = make_store_session(
        alice_uid.as_str(),
        Some(dev2.record.device_id.as_str()),
        now + TimeDelta::seconds(11),
    );
    server
        .identity_store
        .create_session(s_d1.clone(), 1, evict_limits)
        .await
        .unwrap();
    server
        .identity_store
        .create_session(s_d2.clone(), 1, evict_limits)
        .await
        .unwrap();
    assert!(
        server
            .key_vault
            .acquire_edit_lease(
                &ws_m12,
                &res1,
                &alice_uid,
                &dev1.record.device_id,
                s_d1.session_id,
                120,
                now + TimeDelta::seconds(12),
            )
            .await
            .unwrap()
            .acquired
    );
    assert!(
        server
            .key_vault
            .acquire_edit_lease(
                &ws_m12,
                &res2,
                &alice_uid,
                &dev2.record.device_id,
                s_d2.session_id,
                120,
                now + TimeDelta::seconds(12),
            )
            .await
            .unwrap()
            .acquired
    );

    // Creating a 3rd session (unbound) evicts oldest active session `s_d1` (`dev1`).
    let s_new = make_store_session(alice_uid.as_str(), None, now + TimeDelta::seconds(13));
    server
        .identity_store
        .create_session(s_new, 1, evict_limits)
        .await
        .unwrap();
    assert!(
        server
            .key_vault
            .get_edit_lease(&ws_m12, &res1, now + TimeDelta::seconds(13))
            .await
            .unwrap()
            .is_none(),
        "M-2: evicting dev1's sole active session via max_active_per_user must cascade-release dev1's lease"
    );
    assert!(
        server
            .key_vault
            .get_edit_lease(&ws_m12, &res2, now + TimeDelta::seconds(13))
            .await
            .unwrap()
            .is_some(),
        "M-2: non-evicted dev2's lease must remain active"
    );

    // --- M-3 & 4 KiB DPoP cap (HTTP-level) ---
    let editor = server
        .provision_actor("r1_ed@veil.test", "R1Ed!Pass194", false, "dev_r1_ed")
        .await;
    let viewer = server
        .provision_actor("r1_vw@veil.test", "R1Vw!Pass194", false, "dev_r1_vw")
        .await;
    let ws_abac = unique_id("ws_r1_abac");
    let res_open = "res_abac_open";
    let res_tagged = "res_abac_tagged";
    let res_denied = "res_abac_denied";
    server.seed_resource(&ws_abac, res_open).await;
    server.seed_resource(&ws_abac, res_denied).await;
    let mut tagged_rec = make_store_resource(&ws_abac, res_tagged, &editor.user_id, now);
    tagged_rec.classification_tags = vec!["top-secret".to_owned()];
    server
        .key_vault
        .create_opaque_resource(tagged_rec)
        .await
        .unwrap();

    server
        .grant_role(&ws_abac, None, &editor.user_id, WorkspaceRole::Editor)
        .await;
    server
        .grant_role(&ws_abac, None, &viewer.user_id, WorkspaceRole::Viewer)
        .await;

    // Editor acquires leases on all 3 resources BEFORE ABAC deny rules are added.
    for rid in [res_open, res_tagged, res_denied] {
        let (st, body, _) = server
            .dpop_request(
                Method::POST,
                &format!("/v1/workspaces/{ws_abac}/resources/{rid}/edit-lease"),
                &editor.access_token,
                &editor.device,
                None,
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "acquire {rid} failed: {body}");
        assert_eq!(body["acquired"], true);
    }

    // Add (1) tag-conditioned Deny rule on `KeyUnwrapRead` for `top-secret` and
    // (2) resource-scoped Deny rule on `res_abac_denied` for `KeyUnwrapRead`.
    server
        .policy_store
        .create_abac_rule(AbacRule {
            rule_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(&ws_abac).unwrap(),
            resource_id: None,
            effect: AbacEffect::Deny,
            priority: 100,
            condition: AbacCondition::All {
                conditions: vec![
                    AbacCondition::ActionIn {
                        actions: vec![PolicyAction::KeyUnwrapRead],
                    },
                    AbacCondition::ResourceHasAnyTag {
                        tags: vec!["top-secret".to_owned()],
                    },
                ],
            },
            capabilities: None,
            enabled: true,
            created_by: UserId::new(&editor.user_id).unwrap(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    server
        .policy_store
        .create_abac_rule(AbacRule {
            rule_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(&ws_abac).unwrap(),
            resource_id: Some(ResourceId::new(res_denied).unwrap()),
            effect: AbacEffect::Deny,
            priority: 100,
            condition: AbacCondition::ActionIn {
                actions: vec![PolicyAction::KeyUnwrapRead],
            },
            capabilities: None,
            enabled: true,
            created_by: UserId::new(&editor.user_id).unwrap(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    // Single-resource GET returns 403 on blocked resources and 200 on allowed resource.
    for blocked in [res_tagged, res_denied] {
        let (st, _, _) = server
            .dpop_request(
                Method::GET,
                &format!("/v1/workspaces/{ws_abac}/resources/{blocked}/edit-lease"),
                &viewer.access_token,
                &viewer.device,
                None,
                Vec::new(),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "GET {blocked} must be denied");
    }

    // M-3: Workspace-level `GET /v1/workspaces/{ws}/edit-leases` MUST omit BOTH denied
    // resources and return ONLY `res_abac_open`!
    let (st, list_body, _) = server
        .dpop_request(
            Method::GET,
            &format!("/v1/workspaces/{ws_abac}/edit-leases"),
            &viewer.access_token,
            &viewer.device,
            None,
            Vec::new(),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "list leases failed: {list_body}");
    let listed_ids: Vec<&str> = list_body["leases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["resource_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed_ids,
        vec![res_open],
        "M-3: workspace lease listing must filter out tag-denied and resource-denied documents"
    );

    // Low polish: 4 KiB route body limit is enforced inside `require_device_pop` BEFORE
    // DPoP verification (sending >4 KiB with NO DPoP header still fails closed 413).
    let resp_413 = server
        .client
        .post(server.url(&format!(
            "/v1/workspaces/{ws_abac}/resources/{res_open}/edit-lease"
        )))
        .bearer_auth(&editor.access_token)
        .body(vec![b'x'; 5_000])
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp_413.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "require_device_pop must enforce the 4 KiB edit-lease route cap before DPoP verification"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn pg_round1_m1_m2_sibling_session_and_eviction_cascade_parity() {
    let pool = connect_live_pg_pool(4).await;
    let id_store = PostgresIdentityStore::new(pool.clone());
    let policy_store = PostgresPolicyStore::new(pool.clone());
    let kv_store = PostgresKeyVaultStore::new(pool.clone());
    let now = Utc::now();

    let uid = UserId::new(unique_id("usr_pg_r1")).unwrap();
    id_store
        .create_account(make_store_account(
            uid.as_str(),
            &format!("{}@veil.test", uid.as_str()),
            now,
        ))
        .await
        .unwrap();
    let dev1 = StoreTestDevice::generate(uid.as_str(), &unique_id("dev_pg_r1_1"), now);
    let dev2 = StoreTestDevice::generate(uid.as_str(), &unique_id("dev_pg_r1_2"), now);
    kv_store
        .register_device_key(dev1.record.clone())
        .await
        .unwrap();
    kv_store
        .register_device_key(dev2.record.clone())
        .await
        .unwrap();

    let ws_id = WorkspaceId::new(unique_id("ws_pg_r1")).unwrap();
    let res1 = ResourceId::new("res_pg_r1_1").unwrap();
    let res2 = ResourceId::new("res_pg_r1_2").unwrap();
    kv_store
        .create_opaque_resource(make_store_resource(
            ws_id.as_str(),
            res1.as_str(),
            uid.as_str(),
            now,
        ))
        .await
        .unwrap();
    kv_store
        .create_opaque_resource(make_store_resource(
            ws_id.as_str(),
            res2.as_str(),
            uid.as_str(),
            now,
        ))
        .await
        .unwrap();
    policy_store
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws_id.clone(),
            resource_id: None,
            user_id: uid.clone(),
            role: WorkspaceRole::Editor,
            granted_by: uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    // M-1 on Postgres: 2 active sessions on `(uid, dev1)`.
    let s1 = make_store_session(uid.as_str(), Some(dev1.record.device_id.as_str()), now);
    let s2 = make_store_session(
        uid.as_str(),
        Some(dev1.record.device_id.as_str()),
        now + TimeDelta::seconds(1),
    );
    id_store
        .create_session(s1.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    id_store
        .create_session(s2.clone(), 1, TEST_SESSION_LIMITS)
        .await
        .unwrap();
    assert!(
        kv_store
            .acquire_edit_lease(
                &ws_id,
                &res1,
                &uid,
                &dev1.record.device_id,
                s1.session_id,
                120,
                now + TimeDelta::seconds(2),
            )
            .await
            .unwrap()
            .acquired
    );

    id_store
        .revoke_session(s1.session_id, now + TimeDelta::seconds(3))
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws_id, &res1, now + TimeDelta::seconds(3))
            .await
            .unwrap()
            .is_some(),
        "PG M-1: sibling active session on same device must keep edit lease alive"
    );

    id_store
        .revoke_session(s2.session_id, now + TimeDelta::seconds(4))
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws_id, &res1, now + TimeDelta::seconds(4))
            .await
            .unwrap()
            .is_none(),
        "PG M-1: revoking last active session on device must release edit lease"
    );

    // M-2 on Postgres: `max_active_per_user = 2` evicts `s_d1` (`dev1`) and releases `res1`
    // while keeping `dev2`'s `res2` lease intact.
    let evict_limits = SessionCreationLimits {
        max_active_per_user: 2,
        max_retained_per_user: 8,
    };
    let s_d1 = make_store_session(
        uid.as_str(),
        Some(dev1.record.device_id.as_str()),
        now + TimeDelta::seconds(10),
    );
    let s_d2 = make_store_session(
        uid.as_str(),
        Some(dev2.record.device_id.as_str()),
        now + TimeDelta::seconds(11),
    );
    id_store
        .create_session(s_d1.clone(), 1, evict_limits)
        .await
        .unwrap();
    id_store
        .create_session(s_d2.clone(), 1, evict_limits)
        .await
        .unwrap();
    assert!(
        kv_store
            .acquire_edit_lease(
                &ws_id,
                &res1,
                &uid,
                &dev1.record.device_id,
                s_d1.session_id,
                120,
                now + TimeDelta::seconds(12),
            )
            .await
            .unwrap()
            .acquired
    );
    assert!(
        kv_store
            .acquire_edit_lease(
                &ws_id,
                &res2,
                &uid,
                &dev2.record.device_id,
                s_d2.session_id,
                120,
                now + TimeDelta::seconds(12),
            )
            .await
            .unwrap()
            .acquired
    );

    let s_new = make_store_session(uid.as_str(), None, now + TimeDelta::seconds(13));
    id_store
        .create_session(s_new, 1, evict_limits)
        .await
        .unwrap();
    assert!(
        kv_store
            .get_edit_lease(&ws_id, &res1, now + TimeDelta::seconds(13))
            .await
            .unwrap()
            .is_none(),
        "PG M-2: evicted dev1 session must cascade-release dev1 edit lease"
    );
    assert!(
        kv_store
            .get_edit_lease(&ws_id, &res2, now + TimeDelta::seconds(13))
            .await
            .unwrap()
            .is_some(),
        "PG M-2: non-evicted dev2 edit lease must remain active"
    );
}
