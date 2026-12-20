//! Integration test suite for ADR-005 Story 3 (GitHub Issue #184):
//! - Per-account Ed25519 root signing identity (`POST /v1/identity/root`)
//! - Signed monotonic `DeviceRosterStatement` chains (`POST /v1/identity/roster`)
//! - `pending_approval` device enrollment state (`#124`) & scoped recovery-activation `DPoP`
//! - Admin break-glass `POST /v1/identity/root/reset` preserving historical chains read-only
//! - Signed monotonic `WorkspaceAuthorityStatement` chains (`GET/POST /v1/workspaces/{ws}/authority`)
//! - Legacy unsigned workspace-level role lockout (`409 SIGNED_AUTHORITY_REQUIRED`)
//! - Chained `WkekEpochCommitment` (inline manifest create/rotate & standalone `GET/POST`)
//! - Manifest `/share` `strict_pq_hybrid` commitment gate (`400 PQ_HYBRID_KEM_REQUIRED`)
//! - Anti-oracle historical signer roster endpoint (`403 FORBIDDEN` uniform)
//! - `VEIL_REQUIRE_SIGNED_ROSTERS` fail-closed enforcement
//! - `OpenAPI` 3.1.0 1:1 contract parity & live PostgreSQL 16 parity (`#[ignore]`)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use std::sync::atomic::{AtomicI64, Ordering};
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

use veil_server::auth::{AccountRole, AccountStatus};
use veil_server::capability::ExchangeSessionManager;
use veil_server::config::{DEFAULT_MAX_DEVICES_PER_USER, ServerConfig};
use veil_server::dpop::{DEVICE_ID_HEADER, DPOP_HEADER, InMemoryDpopNonceStore};
use veil_server::error::ServerError;
use veil_server::http::{API_ROUTES, AppState, STEP_UP_HEADER, build_router};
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
    PasswordRotation, PolicyStore, PostgresAuditStore, PostgresDpopNonceStore,
    PostgresExchangeSessionStore, PostgresIdentityStore, PostgresKeyVaultStore,
    PostgresPolicyStore,
};

const BOOTSTRAP_TOKEN: &str = "bootstrap-secret-story-184-abcdef0123456789";

#[derive(Debug)]
struct ManualClock {
    now_secs: AtomicI64,
}

impl ManualClock {
    fn new(now_secs: i64) -> Self {
        Self {
            now_secs: AtomicI64::new(now_secs),
        }
    }

    fn advance_secs(&self, delta: i64) {
        self.now_secs.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.now_secs.load(Ordering::SeqCst), 0).expect("valid ts")
    }
}

struct TestServer {
    base_url: String,
    client: Client,
    clock: Arc<ManualClock>,
    _handle: tokio::task::JoinHandle<()>,
}

struct Actor {
    user_id: String,
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

enum DeviceKem {
    Classical(ClientKeyPair),
    Hybrid(Box<HybridClientKeyPair>),
}

struct EnrolledDevice {
    device_id: String,
    user_id: String,
    algorithm: RosterKemAlgorithm,
    kem: DeviceKem,
    dsk: Ed25519SigningKey,
    enrolled_at: i64,
    status: String,
}

impl EnrolledDevice {
    fn x25519_pk_bytes(&self) -> [u8; 32] {
        match &self.kem {
            DeviceKem::Classical(kp) => *kp.public_key().as_bytes(),
            DeviceKem::Hybrid(kp) => *kp.public_key().x25519.as_bytes(),
        }
    }

    fn mlkem_pk_bytes(&self) -> Vec<u8> {
        match &self.kem {
            DeviceKem::Classical(_) => Vec::new(),
            DeviceKem::Hybrid(kp) => kp.public_key().ml_kem_768.as_bytes().to_vec(),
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
            public_key_x25519: self.x25519_pk_bytes(),
            public_key_mlkem: self.mlkem_pk_bytes(),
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
            public_key_x25519: self.x25519_pk_bytes(),
            public_key_mlkem768: self.mlkem_pk_bytes(),
            device_signing_pk: self.dsk.verifying_key().unwrap(),
        }
    }
}

fn gen_ed25519() -> Ed25519SigningKey {
    Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).expect("gen ed25519")
}

fn gen_wkek() -> SecretBuffer {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    SecretBuffer::with_policy(bytes, MemoryLockPolicy::NoLock).expect("wkek secret")
}

fn test_config(require_signed_rosters: bool, require_device_pop: bool) -> ServerConfig {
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
    let mut cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).expect("test config");
    cfg.auth_rate_limit_max_requests = 10_000;
    cfg.argon2.memory_kib = 8 * 1024;
    cfg.argon2.iterations = 1;
    cfg.argon2.parallelism = 1;
    cfg
}

async fn spawn_in_memory_server(
    require_signed_rosters: bool,
    require_device_pop: bool,
) -> TestServer {
    let cfg = Arc::new(test_config(require_signed_rosters, require_device_pop));
    let clock = Arc::new(ManualClock::new(1_770_000_000));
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
    .expect("build AppState");
    spawn_router(state, clock).await
}

async fn spawn_router(state: AppState, clock: Arc<ManualClock>) -> TestServer {
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    TestServer {
        base_url: format!("http://{addr}"),
        client: Client::new(),
        clock,
        _handle: handle,
    }
}

fn generate_totp_code(secret_b32: &str, now_secs: u64) -> String {
    let bytes = Secret::Encoded(secret_b32.to_owned())
        .to_bytes()
        .expect("decode totp secret");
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

#[allow(clippy::too_many_arguments)]
fn sign_dpop_headers(
    method: &str,
    path_and_query: &str,
    device_id: &str,
    dsk: &Ed25519SigningKey,
    access_token: &str,
    step_up_token: &str,
    body_bytes: &[u8],
    ts_secs: i64,
) -> (String, String) {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let canonical_target = canonicalize_dpop_path_and_query(path, query).expect("canonical target");
    let ts_ascii = ts_secs.to_string();
    let nonce = Uuid::new_v4().as_bytes().to_vec();
    let nonce_b64url = URL_SAFE_NO_PAD.encode(&nonce);
    let transcript = build_http_dpop_transcript(
        method,
        &canonical_target,
        device_id,
        &ts_ascii,
        &nonce_b64url,
        access_token.as_bytes(),
        step_up_token.as_bytes(),
        body_bytes,
    );
    let sig = dsk.sign(&transcript).expect("sign dpop");
    let sig_b64url = URL_SAFE_NO_PAD.encode(sig.as_bytes());
    let header_val = format!("v1.{ts_ascii}.{nonce_b64url}.{sig_b64url}");
    (device_id.to_owned(), header_val)
}

async fn send_dpop_json(
    server: &TestServer,
    method: reqwest::Method,
    path_and_query: &str,
    actor: &Actor,
    device: Option<&EnrolledDevice>,
    body: Option<&Value>,
) -> (u16, Value) {
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v).expect("serialize json"),
        None => Vec::new(),
    };
    let url = format!("{}{}", server.base_url, path_and_query);
    let mut req = server
        .client
        .request(method.clone(), &url)
        .header("authorization", format!("Bearer {}", actor.access_token))
        .header(STEP_UP_HEADER, &actor.step_up_token);

    if let Some(dev) = device {
        let ts = server.clock.now().timestamp();
        let (dev_hdr, dpop_hdr) = sign_dpop_headers(
            method.as_str(),
            path_and_query,
            &dev.device_id,
            &dev.dsk,
            &actor.access_token,
            &actor.step_up_token,
            &body_bytes,
            ts,
        );
        req = req
            .header(DEVICE_ID_HEADER, dev_hdr)
            .header(DPOP_HEADER, dpop_hdr);
    }
    if body.is_some() {
        req = req
            .header("content-type", "application/json")
            .body(body_bytes);
    }

    let resp = req.send().await.expect("send http request");
    let status = resp.status().as_u16();
    let json_val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    (status, json_val)
}

async fn bootstrap_admin(server: &TestServer, username: &str, password: &str) -> Actor {
    let resp = server
        .client
        .post(format!("{}/v1/admin/bootstrap", server.base_url))
        .header("x-veil-bootstrap-token", BOOTSTRAP_TOKEN)
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .expect("bootstrap admin");
    assert_eq!(resp.status().as_u16(), 201);
    login_and_enroll_totp(server, username, password).await
}

async fn register_and_enroll_user(server: &TestServer, username: &str, password: &str) -> Actor {
    let resp = server
        .client
        .post(format!("{}/v1/auth/register", server.base_url))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .expect("register user");
    assert_eq!(resp.status().as_u16(), 201);
    login_and_enroll_totp(server, username, password).await
}

async fn login_and_enroll_totp(server: &TestServer, username: &str, password: &str) -> Actor {
    let login = server
        .client
        .post(format!("{}/v1/auth/login", server.base_url))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .expect("login");
    assert_eq!(login.status().as_u16(), 200);
    let login_json: Value = login.json().await.expect("login json");
    let user_id = login_json["user_id"].as_str().unwrap().to_owned();
    let access_token = login_json["access_token"].as_str().unwrap().to_owned();

    let enroll = server
        .client
        .post(format!("{}/v1/auth/totp/enroll", server.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "current_password": password }))
        .send()
        .await
        .expect("totp enroll");
    assert_eq!(enroll.status().as_u16(), 200);
    let enroll_json: Value = enroll.json().await.expect("enroll json");
    let totp_secret = enroll_json["secret_base32"].as_str().unwrap().to_owned();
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
        .expect("totp confirm");
    assert_eq!(confirm.status().as_u16(), 200);
    let confirm_json: Value = confirm.json().await.expect("confirm json");
    let step_up_token = confirm_json["step_up_token"].as_str().unwrap().to_owned();

    Actor {
        user_id,
        access_token,
        step_up_token,
        totp_secret,
    }
}

async fn login_fresh_session_with_step_up(
    server: &TestServer,
    username: &str,
    password: &str,
    totp_secret: &str,
    _totp_step_offset_secs: u64,
) -> Actor {
    server.clock.advance_secs(31);
    let login = server
        .client
        .post(format!("{}/v1/auth/login", server.base_url))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .expect("fresh login");
    assert_eq!(login.status().as_u16(), 200);
    let login_json: Value = login.json().await.expect("login json");
    let user_id = login_json["user_id"].as_str().unwrap().to_owned();
    let access_token = login_json["access_token"].as_str().unwrap().to_owned();

    let code = generate_totp_code(
        totp_secret,
        u64::try_from(server.clock.now().timestamp()).unwrap(),
    );
    let verify = server
        .client
        .post(format!("{}/v1/auth/totp/verify", server.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .expect("totp verify");
    assert_eq!(verify.status().as_u16(), 200);
    let verify_json: Value = verify.json().await.expect("verify json");
    let step_up_token = verify_json["step_up_token"].as_str().unwrap().to_owned();

    Actor {
        user_id,
        access_token,
        step_up_token,
        totp_secret: totp_secret.to_owned(),
    }
}

async fn enroll_v3_device(
    server: &TestServer,
    actor: &Actor,
    device_id: &str,
    hybrid_pq: bool,
) -> EnrolledDevice {
    let kem = if hybrid_pq {
        DeviceKem::Hybrid(Box::new(
            HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap(),
        ))
    } else {
        DeviceKem::Classical(ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap())
    };
    let dsk = gen_ed25519();
    let ts_secs = server.clock.now().timestamp();
    let nonce: [u8; 16] = *Uuid::new_v4().as_bytes();
    let (alg_str, kem_alg_id, x25519_bytes, mlkem_bytes) = match &kem {
        DeviceKem::Hybrid(kp) => (
            "x25519-mlkem768",
            DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
            *kp.public_key().x25519.as_bytes(),
            kp.public_key().ml_kem_768.as_bytes().to_vec(),
        ),
        DeviceKem::Classical(kp) => (
            "x25519",
            DEVICE_SELF_POP_KEM_ALG_X25519,
            *kp.public_key().as_bytes(),
            Vec::new(),
        ),
    };
    let dpk_bytes = *dsk.verifying_key().unwrap().as_bytes();
    let access_hash = sha256_digest(actor.access_token.as_bytes());
    let step_up_hash = sha256_digest(actor.step_up_token.as_bytes());
    let transcript = build_device_self_pop_transcript(
        &actor.user_id,
        device_id,
        kem_alg_id,
        &x25519_bytes,
        &mlkem_bytes,
        &dpk_bytes,
        &access_hash,
        &step_up_hash,
        ts_secs,
        &nonce,
    );
    let sig = dsk.sign(&transcript).unwrap();

    let mut payload = json!({
        "device_id": device_id,
        "public_key_b64": BASE64_STANDARD.encode(x25519_bytes),
        "algorithm": alg_str,
        "public_key_ed25519_b64": BASE64_STANDARD.encode(dpk_bytes),
        "device_self_pop_ts_unix_secs": ts_secs,
        "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
        "device_self_pop_sig_b64": BASE64_STANDARD.encode(sig.as_bytes()),
    });
    if !mlkem_bytes.is_empty() {
        payload.as_object_mut().unwrap().insert(
            "public_key_mlkem768_b64".to_owned(),
            Value::String(BASE64_STANDARD.encode(&mlkem_bytes)),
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
        .expect("enroll device");
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.expect("enroll json");
    let enrolled_at_dt: DateTime<Utc> = body["enrolled_at"]
        .as_str()
        .unwrap()
        .parse()
        .expect("parse enrolled_at");

    EnrolledDevice {
        device_id: device_id.to_owned(),
        user_id: actor.user_id.clone(),
        algorithm: if hybrid_pq {
            RosterKemAlgorithm::X25519MlKem768
        } else {
            RosterKemAlgorithm::X25519
        },
        kem,
        dsk,
        enrolled_at: enrolled_at_dt.timestamp(),
        status: body["status"].as_str().unwrap().to_owned(),
    }
}

fn roster_statement_to_json(stmt: &DeviceRosterStatement) -> Value {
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

fn authority_statement_to_json(stmt: &WorkspaceAuthorityStatement) -> Value {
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

fn build_wrapped_envelope_json(
    wkek: &SecretBuffer,
    dev: &EnrolledDevice,
    workspace_id: &str,
    resource_id: &str,
    key_version: u32,
    use_classical_wrap: bool,
) -> Value {
    let aad = format!("{workspace_id}:{resource_id}:v{key_version}");
    if !use_classical_wrap && let DeviceKem::Hybrid(ref kp) = dev.kem {
        let wrapped = wrap_key_hybrid_with_options(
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
        .expect("wrap hybrid");
        let (ct, tag) = wrapped
            .wrapped_key_ciphertext
            .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
        json!({
            "recipient_user_id": dev.user_id,
            "recipient_device_id": dev.device_id,
            "key_version": key_version,
            "wrap_algorithm": wrapped.algorithm.as_str(),
            "payload_cipher_suite": "aes-256-gcm",
            "ephemeral_public_key_b64": BASE64_STANDARD.encode(wrapped.ephemeral_public_key),
            "kem_ciphertext_b64": BASE64_STANDARD.encode(wrapped.kem_ciphertext.as_ref().unwrap()),
            "nonce_b64": BASE64_STANDARD.encode(wrapped.nonce),
            "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
            "integrity_tag_b64": BASE64_STANDARD.encode(tag),
            "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
        })
    } else {
        let recipient_pk = X25519PublicKey::from_bytes(dev.x25519_pk_bytes());
        let wrapped = wrap_key_with_options(
            wkek,
            &recipient_pk,
            WrapOptions {
                algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
                scope: EnvelopeScope::Workspace,
                key_version,
                aad: aad.as_bytes(),
                lock_policy: Some(MemoryLockPolicy::NoLock),
            },
        )
        .expect("wrap x25519");
        let (ct, tag) = wrapped
            .wrapped_key_ciphertext
            .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
        json!({
            "recipient_user_id": dev.user_id,
            "recipient_device_id": dev.device_id,
            "key_version": key_version,
            "wrap_algorithm": wrapped.algorithm.as_str(),
            "payload_cipher_suite": "aes-256-gcm",
            "ephemeral_public_key_b64": BASE64_STANDARD.encode(wrapped.ephemeral_public_key),
            "nonce_b64": BASE64_STANDARD.encode(wrapped.nonce),
            "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(ct),
            "integrity_tag_b64": BASE64_STANDARD.encode(tag),
            "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn build_signed_commitment(
    wkek: &SecretBuffer,
    workspace_id: &str,
    wk_version: u32,
    prev_commitment_hash: [u8; 32],
    authority_seq: u64,
    authority_statement_hash: [u8; 32],
    wrap_posture: WkekWrapPosture,
    recipient_devices: &[&EnrolledDevice],
    signer_user_id: &str,
    signer_root_generation: u64,
    signer_roster_seq: u64,
    signer_device_id: Option<&str>,
    signer_key: &Ed25519SigningKey,
    issued_at: i64,
) -> WkekEpochCommitment {
    let mut recs: Vec<WkekRecipientDevice> = recipient_devices
        .iter()
        .map(|d| d.to_wkek_recipient())
        .collect();
    recs.sort_by(|a, b| {
        a.user_id
            .as_bytes()
            .cmp(b.user_id.as_bytes())
            .then_with(|| a.device_id.as_bytes().cmp(b.device_id.as_bytes()))
    });
    let recipient_devices_hash =
        compute_recipient_devices_hash(&recs).expect("compute recipient_devices_hash");
    let wkek_key_commitment = compute_wkek_key_commitment(
        wkek,
        workspace_id,
        wk_version,
        &prev_commitment_hash,
        authority_seq,
        &authority_statement_hash,
        wrap_posture,
        CipherSuite::Aes256Gcm,
        &recipient_devices_hash,
    )
    .expect("compute wkek_key_commitment");

    sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: workspace_id.to_owned(),
            wk_version,
            prev_commitment_hash,
            authority_seq,
            authority_statement_hash,
            wrap_posture,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash,
            wkek_key_commitment,
            issued_at,
            signer_user_id: signer_user_id.to_owned(),
            signer_root_generation,
            signer_roster_seq,
            signer_device_id: signer_device_id.map(str::to_owned),
        },
        signer_key,
    )
    .expect("sign wkek epoch commitment")
}

async fn register_root_for_user(
    server: &TestServer,
    actor: &Actor,
    dev: &EnrolledDevice,
    rsk: &Ed25519SigningKey,
) -> (DeviceRosterStatement, [u8; 32]) {
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: actor.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        rsk,
    )
    .expect("sign genesis roster");
    let stmt_hash = hash_device_roster_statement(&stmt).expect("hash genesis roster");
    let body = json!({
        "signature_algorithm": "ed25519",
        "root_public_key_b64": BASE64_STANDARD.encode(rsk.verifying_key().unwrap().as_bytes()),
        "genesis_statement": roster_statement_to_json(&stmt),
    });
    let (status, resp) = send_dpop_json(
        server,
        reqwest::Method::POST,
        "/v1/identity/root",
        actor,
        Some(dev),
        Some(&body),
    )
    .await;
    assert_eq!(status, 201, "POST /v1/identity/root failed: {resp}");
    assert_eq!(resp["root_identity"]["root_generation"], 1);
    assert_eq!(resp["root_identity"]["current_roster_seq"], 1);
    assert_eq!(
        resp["roster_statement"]["statement_hash_hex"],
        hex::encode(stmt_hash)
    );
    (stmt, stmt_hash)
}

#[test]
fn story_184_config_require_signed_rosters_defaults_false_and_parses_strictly() {
    let base: HashMap<String, String> = HashMap::from([
        (
            "VEIL_DATABASE_URL".to_owned(),
            "postgres://localhost/veil".to_owned(),
        ),
        ("VEIL_JWT_SIGNING_KEY_HEX".to_owned(), "11".repeat(32)),
        (
            "VEIL_CAPABILITY_SIGNING_KEY_HEX".to_owned(),
            "22".repeat(32),
        ),
        ("VEIL_TOTP_ENCRYPTION_KEY".to_owned(), "33".repeat(32)),
        ("VEIL_TLS_TERMINATED_BY_PROXY".to_owned(), "true".to_owned()),
    ]);
    let cfg_default = ServerConfig::from_lookup(|k| base.get(k).cloned()).expect("default cfg");
    assert!(!cfg_default.require_signed_rosters);

    let mut env_true = base.clone();
    env_true.insert("VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(), "true".to_owned());
    let cfg_true = ServerConfig::from_lookup(|k| env_true.get(k).cloned()).expect("true cfg");
    assert!(cfg_true.require_signed_rosters);

    let mut env_bad = base;
    env_bad.insert("VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(), "maybe".to_owned());
    assert!(ServerConfig::from_lookup(|k| env_bad.get(k).cloned()).is_err());
}

#[tokio::test]
async fn story_184_root_identity_pending_approval_enrollment_and_roster_lifecycle() {
    let server = spawn_in_memory_server(false, false).await;
    let alice = register_and_enroll_user(&server, "alice_184@veil.test", "Str0ng!Pass184").await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_alice_1", true).await;
    assert_eq!(dev1.status, "active");

    let rsk_alice = gen_ed25519();
    let (genesis_stmt, genesis_hash) =
        register_root_for_user(&server, &alice, &dev1, &rsk_alice).await;

    // Duplicate root registration -> 409 ROOT_IDENTITY_ALREADY_EXISTS.
    let dup_body = json!({
        "signature_algorithm": "ed25519",
        "root_public_key_b64": BASE64_STANDARD.encode(rsk_alice.verifying_key().unwrap().as_bytes()),
        "genesis_statement": roster_statement_to_json(&genesis_stmt),
    });
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev1),
        Some(&dup_body),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(resp["error"]["code"], "ROOT_IDENTITY_ALREADY_EXISTS");

    // Enrolling dev2 on rooted account from fresh unbound session -> status = pending_approval!
    let alice_fresh = login_fresh_session_with_step_up(
        &server,
        "alice_184@veil.test",
        "Str0ng!Pass184",
        &alice.totp_secret,
        30,
    )
    .await;
    let dev2 = enroll_v3_device(&server, &alice_fresh, "dev_alice_2", true).await;
    assert_eq!(dev2.status, "pending_approval");

    // pending_approval device MUST be rejected on non-roster DPoP endpoints (403 DPOP_DEVICE_REVOKED).
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id=dev_alice_2",
            alice.user_id
        ),
        &alice_fresh,
        Some(&dev2),
        None,
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(resp["error"]["code"], "DPOP_DEVICE_REVOKED");

    // pending_approval device MUST be excluded from active recipient public keys.
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id=dev_alice_1",
            alice.user_id
        ),
        &alice,
        Some(&dev1),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let active_devs = resp["devices"].as_array().unwrap();
    assert_eq!(active_devs.len(), 1);
    assert_eq!(active_devs[0]["device_id"], "dev_alice_1");
    assert_eq!(resp["root_identity"]["current_roster_seq"], 1);
    assert_eq!(resp["roster_statement"]["roster_seq"], 1);

    // Attempting self-activation from dev2 WITHOUT revoking active dev1 -> 403 DPOP_DEVICE_REVOKED!
    let mut entries_seq2 = vec![
        dev1.to_roster_entry(RosterDeviceStatus::Active, None),
        dev2.to_roster_entry(RosterDeviceStatus::Active, None),
    ];
    entries_seq2.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let stmt2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: genesis_hash,
            issued_at: server.clock.now().timestamp(),
            entries: entries_seq2,
        },
        &rsk_alice,
    )
    .expect("sign roster seq 2");
    let stmt2_json = roster_statement_to_json(&stmt2);

    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &alice_fresh,
        Some(&dev2),
        Some(&stmt2_json),
    )
    .await;
    assert_eq!(
        status, 403,
        "self-activation while dev1 active must fail: {resp}"
    );
    assert_eq!(resp["error"]["code"], "DPOP_DEVICE_REVOKED");

    // Active dev1 approves dev2 via POST /v1/identity/roster -> 201 Created!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev1),
        Some(&stmt2_json),
    )
    .await;
    assert_eq!(status, 201, "dev1 approving dev2 failed: {resp}");
    assert_eq!(resp["activated_device_ids"], json!(["dev_alice_2"]));
    assert_eq!(resp["root_identity"]["current_roster_seq"], 2);

    // Replay of roster_seq = 2 -> 409 ROSTER_SEQUENCE_CONFLICT.
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev1),
        Some(&stmt2_json),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(resp["error"]["code"], "ROSTER_SEQUENCE_CONFLICT");

    // Forged signature -> 400 DEVICE_ROSTER_INVALID.
    let mut forged = stmt2_json.clone();
    forged["roster_seq"] = json!(3);
    forged["prev_hash_hex"] =
        Value::String(hex::encode(hash_device_roster_statement(&stmt2).unwrap()));
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev1),
        Some(&forged),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(resp["error"]["code"], "DEVICE_ROSTER_INVALID");

    // GET /v1/devices?since_roster_seq=1 returns only roster_seq=2!
    let resp = server
        .client
        .get(format!("{}/v1/devices?since_roster_seq=1", server.base_url))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .send()
        .await
        .expect("list devices");
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.expect("list json");
    assert_eq!(body["roster_statements"].as_array().unwrap().len(), 1);
    assert_eq!(body["roster_statements"][0]["roster_seq"], 2);
    assert_eq!(body["roster_statement"]["roster_seq"], 2);

    // Now dev2 is active and works on normal DPoP routes!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id=dev_alice_2",
            alice.user_id
        ),
        &alice_fresh,
        Some(&dev2),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(resp["devices"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn story_184_scoped_pending_approval_dpop_recovery_activation_and_admin_root_reset() {
    let server = spawn_in_memory_server(false, false).await;
    let admin = bootstrap_admin(&server, "admin_rec@veil.test", "Admin!Pass184").await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_admin_rec", true).await;

    let alice = register_and_enroll_user(&server, "alice_rec@veil.test", "Alice!Pass184").await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_alice_old", true).await;
    let rsk_gen1 = gen_ed25519();
    let (_stmt1, hash1) = register_root_for_user(&server, &alice, &dev1, &rsk_gen1).await;

    // Create a workspace with Alice as Owner + manifest so we verify stale-WKEK cascade!
    let ws = "ws_recovery_184";
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_gen1.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_gen1,
    )
    .unwrap();
    let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev1),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(status, 201);

    let wkek = gen_wkek();
    let comm1 = build_signed_commitment(
        &wkek,
        ws,
        1,
        [0u8; 32],
        1,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev1],
        &alice.user_id,
        1,
        1,
        Some(&dev1.device_id),
        &dev1.dsk,
        server.clock.now().timestamp(),
    );
    let manifest_body = json!({
        "current_blob_id": "blob_rec_v1",
        "key_version": 1,
        "device_id": dev1.device_id,
        "envelopes": [build_wrapped_envelope_json(&wkek, &dev1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        "wkek_commitment": wkek_commitment_to_json(&comm1),
    });
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev1),
        Some(&manifest_body),
    )
    .await;
    assert_eq!(status, 201);

    // Branch (b) recovery: Alice lost dev_alice_old, logs in on fresh unbound session, enrolls dev_alice_new (pending_approval).
    let alice_recovery = login_fresh_session_with_step_up(
        &server,
        "alice_rec@veil.test",
        "Alice!Pass184",
        &alice.totp_secret,
        30,
    )
    .await;
    let dev2 = enroll_v3_device(&server, &alice_recovery, "dev_alice_new", true).await;
    assert_eq!(dev2.status, "pending_approval");

    let now_ts = server.clock.now().timestamp();
    let mut entries = vec![
        dev2.to_roster_entry(RosterDeviceStatus::Active, None),
        dev1.to_roster_entry(RosterDeviceStatus::Revoked, Some(now_ts)),
    ];
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let recovery_stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hash1,
            issued_at: now_ts,
            entries,
        },
        &rsk_gen1,
    )
    .unwrap();

    // Submit recovery-activation from pending_approval dev2: simultaneously activates dev2 AND revokes dev1!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &alice_recovery,
        Some(&dev2),
        Some(&roster_statement_to_json(&recovery_stmt)),
    )
    .await;
    assert_eq!(status, 201, "branch (b) recovery failed: {resp}");
    assert_eq!(resp["activated_device_ids"], json!(["dev_alice_new"]));
    assert_eq!(resp["revoked_device_ids"], json!(["dev_alice_old"]));
    assert_eq!(resp["revoked_sessions"], 1);
    assert_eq!(resp["revoked_envelopes"], 1);
    assert_eq!(resp["affected_stale_workspace_ids"], json!([ws]));
    assert_eq!(resp["session_bound_device_id"], "dev_alice_new");

    // Admin break-glass POST /v1/identity/root/reset -> root_generation = 2, current_roster_seq = 0!
    let rsk_gen2 = gen_ed25519();
    let reset_body = json!({
        "user_id": alice.user_id,
        "signature_algorithm": "ed25519",
        "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_gen2.verifying_key().unwrap().as_bytes()),
    });
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&reset_body),
    )
    .await;
    assert_eq!(status, 200, "admin root reset failed: {resp}");
    assert_eq!(resp["root_identity"]["root_generation"], 2);
    assert_eq!(resp["root_identity"]["current_roster_seq"], 0);
    assert_eq!(resp["revoked_devices"], 1);
    assert_eq!(resp["revoked_sessions"], 1);

    // Branch (a) recovery after root/reset (0 active devices):
    let alice_gen2 = login_fresh_session_with_step_up(
        &server,
        "alice_rec@veil.test",
        "Alice!Pass184",
        &alice.totp_secret,
        60,
    )
    .await;
    let dev3 = enroll_v3_device(&server, &alice_gen2, "dev_alice_gen2", true).await;
    assert_eq!(dev3.status, "pending_approval");

    let stmt_gen2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev3.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_gen2,
    )
    .unwrap();
    let stmt_gen2_json = roster_statement_to_json(&stmt_gen2);

    // Calling POST /v1/identity/roster WITHOUT DPoP MUST fail 401 DPOP_PROOF_MISSING even when VEIL_REQUIRE_DEVICE_POP=false!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &alice_gen2,
        None,
        Some(&stmt_gen2_json),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(resp["error"]["code"], "DPOP_PROOF_MISSING");

    // Calling WITH dev3 DPoP succeeds (Branch (a): 0 active devices exist)!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &alice_gen2,
        Some(&dev3),
        Some(&stmt_gen2_json),
    )
    .await;
    assert_eq!(status, 201, "branch (a) post-reset recovery failed: {resp}");
    assert_eq!(resp["root_identity"]["root_generation"], 2);
    assert_eq!(resp["root_identity"]["current_roster_seq"], 1);
    assert_eq!(resp["activated_device_ids"], json!(["dev_alice_gen2"]));
    assert_eq!(resp["session_bound_device_id"], "dev_alice_gen2");
}

#[tokio::test]
async fn story_184_workspace_authority_chain_rbac_legacy_lockout_and_member_removal_stale_cascade()
{
    let server = spawn_in_memory_server(false, false).await;
    let alice = register_and_enroll_user(&server, "alice_auth@veil.test", "Alice!Pass18499").await;
    let bob = register_and_enroll_user(&server, "bob_auth@veil.test", "Bob!Pass184999").await;
    let carol = register_and_enroll_user(&server, "carol_auth@veil.test", "Carol!Pass18499").await;
    let dave = register_and_enroll_user(&server, "dave_auth@veil.test", "Dave!Pass18499").await;

    let dev_a = enroll_v3_device(&server, &alice, "dev_a_auth", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_b_auth", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_c_auth", true).await;
    let dev_d = enroll_v3_device(&server, &dave, "dev_d_auth", true).await;

    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    let rsk_d = gen_ed25519();

    register_root_for_user(&server, &alice, &dev_a, &rsk_a).await;
    register_root_for_user(&server, &bob, &dev_b, &rsk_b).await;
    register_root_for_user(&server, &carol, &dev_c, &rsk_c).await;
    register_root_for_user(&server, &dave, &dev_d, &rsk_d).await;

    let ws = "ws_authority_184";
    let now_ts = server.clock.now().timestamp();

    // Seq 1: Alice genesis Owner.
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let hash1 = hash_workspace_authority_statement(&auth1).unwrap();
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(status, 201, "auth1 failed: {resp}");

    // Legacy unsigned POST /v1/policies/{ws}/roles (workspace-level) is immediately locked out!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &alice,
        Some(&dev_a),
        Some(&json!({ "user_id": bob.user_id, "role": "editor" })),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(resp["error"]["code"], "SIGNED_AUTHORITY_REQUIRED");

    // Seq 2: Alice adds Bob (Admin) and Carol (Editor).
    let mut members2 = vec![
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
        WorkspaceAuthorityMember {
            user_id: carol.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_c.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members2.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: hash1,
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: members2.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    let hash2 = hash_workspace_authority_statement(&auth2).unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth2)),
    )
    .await;
    assert_eq!(status, 201);

    // Create manifest with Alice, Bob, Carol envelopes + inline WkekEpochCommitment (H-3).
    let wkek = gen_wkek();
    let comm1 = build_signed_commitment(
        &wkek,
        ws,
        1,
        [0u8; 32],
        2,
        hash2,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b, &dev_c],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        now_ts,
    );
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_auth_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek, &dev_c, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(status, 201);

    // #179 escalation check: Bob (Admin) tries to grant Dave Owner -> 403 FORBIDDEN!
    let mut bad_members = members2.clone();
    bad_members.push(WorkspaceAuthorityMember {
        user_id: dave.user_id.clone(),
        role: WorkspaceAuthorityRole::Owner,
        member_root_pk: rsk_d.verifying_key().unwrap().as_bytes().to_vec(),
    });
    bad_members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let bad_auth3 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: hash2,
            signer_user_id: bob.user_id.clone(),
            issued_at: now_ts,
            members: bad_members,
        },
        &rsk_b,
    )
    .unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &bob,
        Some(&dev_b),
        Some(&authority_statement_to_json(&bad_auth3)),
    )
    .await;
    assert_eq!(status, 403);

    // Bob (Admin) legally adds Dave as Viewer in seq 3 -> 201 Created!
    let mut members3 = members2;
    members3.push(WorkspaceAuthorityMember {
        user_id: dave.user_id.clone(),
        role: WorkspaceAuthorityRole::Viewer,
        member_root_pk: rsk_d.verifying_key().unwrap().as_bytes().to_vec(),
    });
    members3.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth3 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: hash2,
            signer_user_id: bob.user_id.clone(),
            issued_at: now_ts,
            members: members3.clone(),
        },
        &rsk_b,
    )
    .unwrap();
    let hash3 = hash_workspace_authority_statement(&auth3).unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &bob,
        Some(&dev_b),
        Some(&authority_statement_to_json(&auth3)),
    )
    .await;
    assert_eq!(status, 201);

    // Seq 4: Alice removes Carol -> revokes Carol's manifest envelope & marks WKEK stale!
    let members4: Vec<WorkspaceAuthorityMember> = members3
        .into_iter()
        .filter(|m| m.user_id != carol.user_id)
        .collect();
    let auth4 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 4,
            genesis_wk_version: 1,
            prev_hash: hash3,
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: members4,
        },
        &rsk_a,
    )
    .unwrap();
    let hash4 = hash_workspace_authority_statement(&auth4).unwrap();
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth4)),
    )
    .await;
    assert_eq!(status, 201, "auth4 removal failed: {resp}");
    assert_eq!(resp["removed_user_ids"], json!([carol.user_id]));
    assert_eq!(resp["revoked_envelopes"], 1);
    assert_eq!(resp["wkek_marked_stale"], true);
    assert_eq!(resp["affected_stale_workspace_ids"], json!([ws]));

    // Seq 5: Even if a malicious client signs a genuine Ed25519 ownerless
    // WorkspaceAuthorityStatement bypassing veil-crypto's sign_workspace_authority_statement
    // guard, the server verifies the signature and rejects it with 409 LAST_WORKSPACE_OWNER!
    let mut ownerless_stmt = WorkspaceAuthorityStatement {
        format_version: 1,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: ws.to_owned(),
        authority_seq: 5,
        genesis_wk_version: 1,
        prev_hash: hash4,
        signer_user_id: alice.user_id.clone(),
        signer_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        issued_at: now_ts,
        members: vec![WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        }],
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    };
    let ownerless_transcript = encode_workspace_authority_transcript(&ownerless_stmt).unwrap();
    ownerless_stmt.signature = rsk_a.sign(&ownerless_transcript).unwrap();
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&ownerless_stmt)),
    )
    .await;
    assert_eq!(
        status, 409,
        "ownerless authority must fail with 409 LAST_WORKSPACE_OWNER: {resp}"
    );
    assert_eq!(resp["error"]["code"], "LAST_WORKSPACE_OWNER");

    // GET /v1/workspaces/{ws}/authority?since_authority_seq=2 returns seqs 3 & 4 for active member Dave,
    // and 403 FORBIDDEN for removed Carol!
    let resp_dave = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/authority?since_authority_seq=2",
            server.base_url
        ))
        .header("authorization", format!("Bearer {}", dave.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_dave.status().as_u16(), 200);
    let body_dave: Value = resp_dave.json().await.unwrap();
    assert_eq!(body_dave["latest_authority_seq"], 4);
    assert_eq!(body_dave["genesis_wk_version"], 1);
    assert_eq!(body_dave["statements"].as_array().unwrap().len(), 2);

    let resp_carol = server
        .client
        .get(format!("{}/v1/workspaces/{ws}/authority", server.base_url))
        .header("authorization", format!("Bearer {}", carol.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_carol.status().as_u16(), 403);
}

#[tokio::test]
async fn story_184_wkek_epoch_commitment_inline_standalone_strict_pq_and_require_signed_rosters() {
    let server = spawn_in_memory_server(true, false).await;
    let alice = register_and_enroll_user(&server, "alice_wk@veil.test", "Alice!Pass18499").await;
    let bob = register_and_enroll_user(&server, "bob_wk@veil.test", "Bob!Pass184999").await;

    // Under VEIL_REQUIRE_SIGNED_ROSTERS=true, non-Ed25519 legacy device enrollment -> 401 DPOP_PROOF_MISSING!
    let legacy_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let legacy_resp = server
        .client
        .post(format!("{}/v1/devices/enroll", server.base_url))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_legacy_rejected",
            "public_key_b64": BASE64_STANDARD.encode(legacy_kp.public_key().as_bytes()),
            "algorithm": "x25519",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_resp.status().as_u16(), 401);

    let dev_a = enroll_v3_device(&server, &alice, "dev_a_wk", true).await;
    let dev_b_classical = enroll_v3_device(&server, &bob, "dev_b_classical", false).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root_for_user(&server, &alice, &dev_a, &rsk_a).await;
    register_root_for_user(&server, &bob, &dev_b_classical, &rsk_b).await;

    let ws = "ws_wkek_184";
    let now_ts = server.clock.now().timestamp();

    // Genesis authority seq=1 (Alice Owner only, per H-1) followed by seq=2 adding Bob (Editor).
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(status, 201);

    let mut members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: auth1_hash,
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members,
        },
        &rsk_a,
    )
    .unwrap();
    let auth2_hash = hash_workspace_authority_statement(&auth2).unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth2)),
    )
    .await;
    assert_eq!(status, 201);

    let wkek1 = gen_wkek();

    // Under VEIL_REQUIRE_SIGNED_ROSTERS=true, manifest create WITHOUT wkek_commitment -> 409 WKEK_COMMITMENT_REQUIRED!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_wk_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(resp["error"]["code"], "WKEK_COMMITMENT_REQUIRED");

    // Manifest create WITH inline signed WkekEpochCommitment (strict_pq_hybrid, signed by DSK_alice at roster_seq=1)!
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        2,
        auth2_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        now_ts,
    );
    let comm1_hash = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_wk_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(
        status, 201,
        "manifest create with inline commitment failed: {resp}"
    );
    assert_eq!(
        resp["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(comm1_hash)
    );
    assert_eq!(resp["wkek_commitment"]["wrap_posture"], "strict_pq_hybrid");

    // GET /v1/workspaces/{ws}/wkek-commitment returns comm1!
    let get_comm = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/wkek-commitment",
            server.base_url
        ))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(get_comm.status().as_u16(), 200);
    let get_comm_body: Value = get_comm.json().await.unwrap();
    assert_eq!(
        get_comm_body["commitment_hash_hex"],
        hex::encode(comm1_hash)
    );

    // Manifest retrieval GET /v1/keys/envelopes/res_workspace_manifest includes wkek_commitment!
    let (status, env_resp) = send_dpop_json(
        &server,
        reqwest::Method::GET,
        &format!(
            "/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws}&device_id={}",
            dev_a.device_id
        ),
        &alice,
        Some(&dev_a),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        env_resp["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(comm1_hash)
    );

    // ADR-005 §3.2.3: Manifest /share with classical wrap while WkekEpochCommitment[1] commits
    // `strict_pq_hybrid` MUST be rejected with 400 PQ_HYBRID_KEM_REQUIRED even when global VEIL_REQUIRE_PQ_HYBRID_KEM=false!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_b_classical, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, true)],
        })),
    )
    .await;
    assert_eq!(status, 400, "strict_pq_hybrid share gate failed: {resp}");
    assert_eq!(resp["error"]["code"], "PQ_HYBRID_KEM_REQUIRED");

    // Rotate manifest to wk_version=2 (mixed_classical covering dev_a + dev_b_classical) with chained commitment!
    let wkek2 = gen_wkek();
    let comm2 = build_signed_commitment(
        &wkek2,
        ws,
        2,
        comm1_hash,
        2,
        auth2_hash,
        WkekWrapPosture::MixedClassical,
        &[&dev_a, &dev_b_classical],
        &alice.user_id,
        1,
        0,
        None, // signed directly by RSK_alice
        &rsk_a,
        now_ts,
    );
    let comm2_hash = hash_wkek_epoch_commitment(&comm2).unwrap();

    // Tampering recipient_devices_hash -> 400 WKEK_COMMITMENT_INVALID.
    let mut bad_comm2 = wkek_commitment_to_json(&comm2);
    bad_comm2["recipient_devices_hash_hex"] = Value::String("ff".repeat(32));
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_wk_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_wrapped_envelope_json(&wkek2, &dev_b_classical, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, true),
            ],
            "wkek_commitment": bad_comm2,
        })),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(resp["error"]["code"], "WKEK_COMMITMENT_INVALID");

    // Valid chained rotation succeeds 200 OK!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_wk_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_wrapped_envelope_json(&wkek2, &dev_b_classical, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, true),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm2),
        })),
    )
    .await;
    assert_eq!(status, 200, "chained manifest rotation failed: {resp}");
    assert_eq!(resp["wkek_commitment"]["wk_version"], 2);
    assert_eq!(
        resp["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(comm2_hash)
    );
    assert_eq!(
        resp["wkek_commitment"]["prev_commitment_hash_hex"],
        hex::encode(comm1_hash)
    );
}

#[tokio::test]
async fn story_184_historical_signer_roster_anti_oracle_and_post_reset_preservation() {
    let server = spawn_in_memory_server(false, false).await;
    let admin = bootstrap_admin(&server, "admin_hist@veil.test", "Admin!Pass184").await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_admin_hist", true).await;

    let alice = register_and_enroll_user(&server, "alice_hist@veil.test", "Alice!Pass18499").await;
    let carol = register_and_enroll_user(&server, "carol_hist@veil.test", "Carol!Pass18499").await;
    let eve = register_and_enroll_user(&server, "eve_hist@veil.test", "Eve!Pass184999").await;

    let dev_a = enroll_v3_device(&server, &alice, "dev_a_hist", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_c_hist", true).await;
    let dev_e = enroll_v3_device(&server, &eve, "dev_e_hist", true).await;

    let rsk_a1 = gen_ed25519();
    let rsk_c = gen_ed25519();
    let rsk_e = gen_ed25519();

    register_root_for_user(&server, &alice, &dev_a, &rsk_a1).await;
    register_root_for_user(&server, &carol, &dev_c, &rsk_c).await;
    register_root_for_user(&server, &eve, &dev_e, &rsk_e).await;

    let ws = "ws_hist_184";
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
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
    let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(status, 201);

    let mut members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: carol.user_id.clone(),
            role: WorkspaceAuthorityRole::Viewer,
            member_root_pk: rsk_c.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: auth1_hash,
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members,
        },
        &rsk_a1,
    )
    .unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth2)),
    )
    .await;
    assert_eq!(status, 201);

    // Admin resets Alice's root key to generation 2!
    let rsk_a2 = gen_ed25519();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_a2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(status, 200);

    // Active member Carol fetches Alice's preserved root_generation=1 roster -> 200 OK!
    let resp = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/{}/roster?root_generation=1",
            server.base_url, alice.user_id
        ))
        .header("authorization", format!("Bearer {}", carol.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["statements"].as_array().unwrap().len(), 1);
    assert_eq!(body["statements"][0]["root_generation"], 1);

    // Anti-oracle checks: Carol querying non-member Eve AND nonexistent user -> IDENTICAL 403 FORBIDDEN!
    let r_eve = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/{}/roster",
            server.base_url, eve.user_id
        ))
        .header("authorization", format!("Bearer {}", carol.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(r_eve.status().as_u16(), 403);
    let body_eve: Value = r_eve.json().await.unwrap();

    let r_missing = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/usr_nonexistent_999/roster",
            server.base_url
        ))
        .header("authorization", format!("Bearer {}", carol.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing.status().as_u16(), 403);
    let body_missing: Value = r_missing.json().await.unwrap();
    assert_eq!(
        body_eve, body_missing,
        "anti-oracle 403 responses must be identical"
    );

    // Outsider Eve querying Alice -> 403 FORBIDDEN!
    let r_outsider = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/{}/roster",
            server.base_url, alice.user_id
        ))
        .header("authorization", format!("Bearer {}", eve.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(r_outsider.status().as_u16(), 403);

    // Query validation: since_roster_seq without root_generation -> 400 INVALID_QUERY.
    let r_bad_q = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/{}/roster?since_roster_seq=1",
            server.base_url, alice.user_id
        ))
        .header("authorization", format!("Bearer {}", carol.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_q.status().as_u16(), 400);
    let bad_q_body: Value = r_bad_q.json().await.unwrap();
    assert_eq!(bad_q_body["error"]["code"], "INVALID_QUERY");
}

#[test]
fn story_184_openapi_3_1_matches_all_49_api_routes_and_story_3_schemas() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/openapi/veil-server-v1.json"
    ))
    .expect("read OpenAPI 3.1.0 spec");
    assert!(
        !raw.contains("DPOP_SIGNATURE_INVALID"),
        "OpenAPI spec must not reference nonexistent DPOP_SIGNATURE_INVALID"
    );
    let spec: Value = serde_json::from_str(&raw).expect("valid OpenAPI JSON");
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(
        API_ROUTES.len(),
        55,
        "expected 55 total routes (49 existing + 2 ADR-005 Story 4 routes + 4 edit-lease routes)"
    );

    let paths = spec["paths"].as_object().expect("paths object");
    let mut spec_routes: BTreeSet<(String, String)> = BTreeSet::new();
    for (path, item) in paths {
        for method in ["get", "post", "put", "delete", "patch"] {
            if item.get(method).is_some() {
                spec_routes.insert((method.to_ascii_uppercase(), path.clone()));
            }
        }
    }
    let code_routes: BTreeSet<(String, String)> = API_ROUTES
        .iter()
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
    assert_eq!(
        spec_routes, code_routes,
        "OpenAPI paths must match API_ROUTES 1:1"
    );

    // Verify Story 3 error codes, RBAC descriptions, and security parity.
    let roster_401 = paths["/v1/identity/roster"]["post"]["responses"]["401"]["description"]
        .as_str()
        .unwrap();
    assert!(
        roster_401.contains("DPOP_PROOF_INVALID"),
        "roster 401 missing DPOP_PROOF_INVALID: {roster_401}"
    );
    assert!(
        !roster_401.contains("DPOP_SIGNATURE_INVALID"),
        "roster 401 still contains DPOP_SIGNATURE_INVALID: {roster_401}"
    );

    let reset_sec = paths["/v1/identity/root/reset"]["post"]["security"]
        .as_array()
        .unwrap();
    assert_eq!(
        reset_sec.len(),
        2,
        "POST /v1/identity/root/reset must list both DPoP and non-DPoP admin security alternatives"
    );

    let auth_get_summary = paths["/v1/workspaces/{workspace_id}/authority"]["get"]["summary"]
        .as_str()
        .unwrap();
    let auth_get_403 = paths["/v1/workspaces/{workspace_id}/authority"]["get"]["responses"]["403"]
        ["description"]
        .as_str()
        .unwrap();
    assert!(
        auth_get_summary.contains("GlobalAdmin") && auth_get_403.contains("GlobalAdmin"),
        "GET /authority must document GlobalAdmin access: summary={auth_get_summary}, 403={auth_get_403}"
    );

    let env_400 = paths["/v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes"]["post"]
        ["responses"]["400"]["description"]
        .as_str()
        .unwrap();
    let env_409 = paths["/v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes"]["post"]
        ["responses"]["409"]["description"]
        .as_str()
        .unwrap();
    assert!(env_400.contains("WKEK_COMMITMENT_INVALID"));
    for code in [
        "WKEK_EPOCH_STALE",
        "SIGNED_AUTHORITY_REQUIRED",
        "WKEK_COMMITMENT_REQUIRED",
        "WKEK_COMMITMENT_CONFLICT",
    ] {
        assert!(
            env_409.contains(code),
            "POST /envelopes 409 missing {code}: {env_409}"
        );
    }

    let rot_400 = paths["/v1/keys/rotate"]["post"]["responses"]["400"]["description"]
        .as_str()
        .unwrap();
    let rot_409 = paths["/v1/keys/rotate"]["post"]["responses"]["409"]["description"]
        .as_str()
        .unwrap();
    assert!(rot_400.contains("WKEK_COMMITMENT_INVALID"));
    for code in [
        "WKEK_EPOCH_STALE",
        "SIGNED_AUTHORITY_REQUIRED",
        "WKEK_COMMITMENT_REQUIRED",
        "WKEK_COMMITMENT_CONFLICT",
    ] {
        assert!(
            rot_409.contains(code),
            "POST /keys/rotate 409 missing {code}: {rot_409}"
        );
    }

    let share_400 = paths["/v1/workspaces/{workspace_id}/resources/{resource_id}/share"]["post"]
        ["responses"]["400"]["description"]
        .as_str()
        .unwrap();
    assert!(
        share_400.contains("PQ_HYBRID_KEM_REQUIRED"),
        "POST /share 400 missing PQ_HYBRID_KEM_REQUIRED: {share_400}"
    );

    for (path, method) in [
        ("/v1/policies/{workspace_id}/roles", "post"),
        ("/v1/policies/{workspace_id}/roles/revoke", "post"),
        ("/v1/policies/{workspace_id}/roles/{user_id}", "delete"),
    ] {
        let desc = paths[path][method]["responses"]["409"]["description"]
            .as_str()
            .unwrap();
        assert!(
            desc.contains("SIGNED_AUTHORITY_REQUIRED"),
            "{method} {path} 409 missing SIGNED_AUTHORITY_REQUIRED: {desc}"
        );
    }

    let schemas = spec["components"]["schemas"]
        .as_object()
        .expect("schemas object");
    for required_schema in [
        "DeviceRosterEntry",
        "DeviceRosterStatementInput",
        "DeviceRosterStatement",
        "AccountRootIdentitySummary",
        "RegisterIdentityRootRequest",
        "RegisterIdentityRootResponse",
        "AppendDeviceRosterResponse",
        "ResetIdentityRootRequest",
        "ResetIdentityRootResponse",
        "WorkspaceAuthorityMember",
        "WorkspaceAuthorityStatementInput",
        "WorkspaceAuthorityStatement",
        "WorkspaceAuthorityChainResponse",
        "AppendWorkspaceAuthorityResponse",
        "WkekEpochCommitmentInput",
        "WkekEpochCommitment",
        "HistoricalSignerRosterResponse",
    ] {
        assert!(
            schemas.contains_key(required_schema),
            "OpenAPI spec missing schema `{required_schema}`"
        );
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn story_184_pg_migration_0012_idempotency_constraints_and_full_e2e_parity() {
    let db_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .expect("VEIL_TEST_DATABASE_URL must be set for live PostgreSQL 16 verification");
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&db_url)
        .await
        .expect("connect to Postgres");

    // 1. Run all 12 migrations twice to prove 100% idempotency!
    let pg_identity = PostgresIdentityStore::new(pool.clone());
    pg_identity.migrate().await.expect("first migration run");
    pg_identity
        .migrate()
        .await
        .expect("second idempotent migration run");

    let applied_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _veil_schema_migrations")
        .fetch_one(&pool)
        .await
        .expect("count applied migrations");
    assert_eq!(applied_count, 14);

    // 2. Spawn live HTTP server backed by real PostgreSQL 16 stores!
    let cfg = Arc::new(test_config(false, false));
    let clock = Arc::new(ManualClock::new(1_770_000_000));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let state = AppState::with_all_stores_and_dpop(
        cfg,
        Arc::new(pg_identity),
        Arc::new(PostgresPolicyStore::new(pool.clone())),
        Arc::new(PostgresKeyVaultStore::new(pool.clone())),
        Arc::new(PostgresAuditStore::new(pool.clone())),
        Arc::new(PostgresExchangeSessionStore::new(pool.clone())),
        Arc::new(PostgresDpopNonceStore::new(pool.clone())),
        clock_dyn,
    )
    .expect("build PG AppState");
    let server = spawn_router(state, clock).await;

    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let admin = bootstrap_admin(
        &server,
        &format!("pg_admin_{suffix}@veil.test"),
        "Admin!Pg18499",
    )
    .await;
    let admin_dev = enroll_v3_device(&server, &admin, &format!("dev_pg_adm_{suffix}"), true).await;

    let alice = register_and_enroll_user(
        &server,
        &format!("pg_alice_{suffix}@veil.test"),
        "Alice!Pg18499",
    )
    .await;
    let bob = register_and_enroll_user(
        &server,
        &format!("pg_bob_{suffix}@veil.test"),
        "Bob!Pg1849999",
    )
    .await;
    let dev_a1 = enroll_v3_device(&server, &alice, &format!("dev_pg_a1_{suffix}"), true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, &format!("dev_pg_b1_{suffix}"), true).await;

    let rsk_a1 = gen_ed25519();
    let rsk_b1 = gen_ed25519();
    let (_, hash_a1) = register_root_for_user(&server, &alice, &dev_a1, &rsk_a1).await;
    register_root_for_user(&server, &bob, &dev_b1, &rsk_b1).await;

    // Enroll pending_approval dev_a2 on PG and verify recovery-activation branch (b)!
    let alice_fresh = login_fresh_session_with_step_up(
        &server,
        &format!("pg_alice_{suffix}@veil.test"),
        "Alice!Pg18499",
        &alice.totp_secret,
        30,
    )
    .await;
    let dev_a2 =
        enroll_v3_device(&server, &alice_fresh, &format!("dev_pg_a2_{suffix}"), true).await;
    assert_eq!(dev_a2.status, "pending_approval");

    let now_ts = server.clock.now().timestamp();
    let mut entries = vec![
        dev_a1.to_roster_entry(RosterDeviceStatus::Revoked, Some(now_ts)),
        dev_a2.to_roster_entry(RosterDeviceStatus::Active, None),
    ];
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let stmt_a2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hash_a1,
            issued_at: now_ts,
            entries,
        },
        &rsk_a1,
    )
    .unwrap();
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &alice_fresh,
        Some(&dev_a2),
        Some(&roster_statement_to_json(&stmt_a2)),
    )
    .await;
    assert_eq!(status, 201, "PG branch (b) recovery failed: {resp}");
    assert_eq!(resp["session_bound_device_id"], dev_a2.device_id);

    // Workspace authority + inline WKEK commitment + standalone duplicate 409 on PG!
    let ws = format!("ws_pg_{suffix}");
    PostgresPolicyStore::new(pool.clone())
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: WorkspaceId::new(&ws).unwrap(),
            resource_id: None,
            user_id: UserId::new(&alice.user_id).unwrap(),
            role: WorkspaceRole::Owner,
            granted_by: UserId::new(&admin.user_id).unwrap(),
            granted_at: server.clock.now(),
            revoked_at: None,
        })
        .await
        .unwrap();
    let mut members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_b1.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members,
        },
        &rsk_a1,
    )
    .unwrap();
    let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
    let (status, _) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice_fresh,
        Some(&dev_a2),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(status, 201);

    // Legacy role mutation locked out on PG!
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &alice_fresh,
        Some(&dev_a2),
        Some(&json!({ "user_id": bob.user_id, "role": "viewer" })),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(resp["error"]["code"], "SIGNED_AUTHORITY_REQUIRED");

    let wkek1 = gen_wkek();
    let comm1 = build_signed_commitment(
        &wkek1,
        &ws,
        1,
        [0u8; 32],
        1,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a2],
        &alice.user_id,
        1,
        2,
        Some(&dev_a2.device_id),
        &dev_a2.dsk,
        now_ts,
    );
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice_fresh,
        Some(&dev_a2),
        Some(&json!({
            "current_blob_id": "blob_pg_v1",
            "key_version": 1,
            "device_id": dev_a2.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a2, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(
        status, 201,
        "PG manifest create with commitment failed: {resp}"
    );

    // Duplicate standalone POST /wkek-commitment -> 409 WKEK_COMMITMENT_CONFLICT.
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &alice_fresh,
        Some(&dev_a2),
        Some(&wkek_commitment_to_json(&comm1)),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(resp["error"]["code"], "WKEK_COMMITMENT_CONFLICT");

    // Admin break-glass root reset on PG + historical roster preserved for Bob!
    let rsk_a2 = gen_ed25519();
    let (status, resp) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_a2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(status, 200, "PG admin root reset failed: {resp}");
    assert_eq!(resp["root_identity"]["root_generation"], 2);
    assert_eq!(resp["root_identity"]["current_roster_seq"], 0);
    assert_eq!(resp["affected_stale_workspace_ids"], json!([ws]));

    let hist_resp = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/{}/roster?root_generation=1",
            server.base_url, alice.user_id
        ))
        .header("authorization", format!("Bearer {}", bob.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(hist_resp.status().as_u16(), 200);
    let hist_body: Value = hist_resp.json().await.unwrap();
    assert_eq!(hist_body["statements"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn story_184_global_admin_authority_read_migrated_genesis_post_reset_and_resource_scoped_roles()
 {
    let server = spawn_in_memory_server(false, false).await;
    let gadmin = bootstrap_admin(&server, "gadmin_edge@veil.test", "GAdmin!Edge99").await;
    let gadmin_dev = enroll_v3_device(&server, &gadmin, "dev_gadmin_edge", true).await;

    let owner = register_and_enroll_user(&server, "owner_edge@veil.test", "Owner!Edge99").await;
    let bob = register_and_enroll_user(&server, "bob_edge@veil.test", "Bob!Edge9999").await;
    let carol = register_and_enroll_user(&server, "carol_edge@veil.test", "Carol!Edge99").await;
    let outsider =
        register_and_enroll_user(&server, "outsider_edge@veil.test", "Outsider!Edge99").await;

    let dev_owner = enroll_v3_device(&server, &owner, "dev_owner_edge", true).await;
    let dev_bob = enroll_v3_device(&server, &bob, "dev_bob_edge", true).await;
    let dev_carol = enroll_v3_device(&server, &carol, "dev_carol_edge", true).await;

    let rsk_owner = gen_ed25519();
    let rsk_bob = gen_ed25519();
    let rsk_carol = gen_ed25519();
    register_root_for_user(&server, &owner, &dev_owner, &rsk_owner).await;
    register_root_for_user(&server, &bob, &dev_bob, &rsk_bob).await;
    register_root_for_user(&server, &carol, &dev_carol, &rsk_carol).await;

    // 1. Pre-ADR-005 migrated workspace: legacy roles + manifest at wk_version = 3.
    let ws = "ws_migrated_edge";
    for (uid, role) in [
        (&owner.user_id, "owner"),
        (&bob.user_id, "editor"),
        (&carol.user_id, "editor"),
    ] {
        let (st, body) = send_dpop_json(
            &server,
            reqwest::Method::POST,
            &format!("/v1/policies/{ws}/roles"),
            &gadmin,
            Some(&gadmin_dev),
            Some(&json!({ "user_id": uid, "role": role })),
        )
        .await;
        assert_eq!(st, 201, "legacy role grant failed: {body}");
    }

    let wkek1 = gen_wkek();
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &owner,
        Some(&dev_owner),
        Some(&json!({
            "current_blob_id": "blob_mig_v1",
            "key_version": 1,
            "device_id": dev_owner.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_owner, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_bob, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_carol, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
        })),
    )
    .await;
    assert_eq!(st, 201, "legacy manifest create v1 failed: {body}");

    for next_ver in [2u32, 3u32] {
        let wk = gen_wkek();
        let (st, body) = send_dpop_json(
            &server,
            reqwest::Method::POST,
            "/v1/keys/rotate",
            &owner,
            Some(&dev_owner),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": format!("blob_mig_v{next_ver}"),
                "new_key_version": next_ver,
                "device_id": dev_owner.device_id,
                "envelopes": [
                    build_wrapped_envelope_json(&wk, &dev_owner, ws, WORKSPACE_MANIFEST_RESOURCE_ID, next_ver, false),
                    build_wrapped_envelope_json(&wk, &dev_bob, ws, WORKSPACE_MANIFEST_RESOURCE_ID, next_ver, false),
                    build_wrapped_envelope_json(&wk, &dev_carol, ws, WORKSPACE_MANIFEST_RESOURCE_ID, next_ver, false),
                ],
            })),
        )
        .await;
        assert_eq!(st, 200, "legacy manifest rotate v{next_ver} failed: {body}");
    }

    let now_ts = server.clock.now().timestamp();
    let mut members_all = vec![
        WorkspaceAuthorityMember {
            user_id: owner.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_owner.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_bob.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: carol.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_carol.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members_all.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));

    // Genesis with genesis_wk_version = 1 rejected (must equal current_wk_version + 1 = 4).
    let auth1_bad = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: owner.user_id.clone(),
            issued_at: now_ts,
            members: members_all.clone(),
        },
        &rsk_owner,
    )
    .unwrap();
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &owner,
        Some(&dev_owner),
        Some(&authority_statement_to_json(&auth1_bad)),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(body["error"]["code"], "WORKSPACE_AUTHORITY_INVALID");

    // Genesis with genesis_wk_version = 4 accepted.
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 1,
            genesis_wk_version: 4,
            prev_hash: [0u8; 32],
            signer_user_id: owner.user_id.clone(),
            issued_at: now_ts,
            members: members_all.clone(),
        },
        &rsk_owner,
    )
    .unwrap();
    let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &owner,
        Some(&dev_owner),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201, "migrated genesis failed: {body}");

    // 2. ADR-005 §3.6 RBAC: GlobalAdmin (non-member) -> 200 OK; non-member non-admin -> 403.
    let r_gadmin = server
        .client
        .get(format!("{}/v1/workspaces/{ws}/authority", server.base_url))
        .header("authorization", format!("Bearer {}", gadmin.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_gadmin.status().as_u16(),
        200,
        "GlobalAdmin must be allowed to inspect GET /v1/workspaces/{{ws}}/authority"
    );
    let gadmin_chain: Value = r_gadmin.json().await.unwrap();
    assert_eq!(gadmin_chain["latest_authority_seq"], 1);
    assert_eq!(gadmin_chain["genesis_wk_version"], 4);

    let r_outsider = server
        .client
        .get(format!("{}/v1/workspaces/{ws}/authority", server.base_url))
        .header("authorization", format!("Bearer {}", outsider.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(r_outsider.status().as_u16(), 403);

    // 3. Immutable genesis_wk_version on authority_seq = 2 (5 rejected, 4 accepted).
    let auth2_bad = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 5,
            prev_hash: auth1_hash,
            signer_user_id: owner.user_id.clone(),
            issued_at: now_ts + 1,
            members: members_all.clone(),
        },
        &rsk_owner,
    )
    .unwrap();
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &owner,
        Some(&dev_owner),
        Some(&authority_statement_to_json(&auth2_bad)),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(body["error"]["code"], "WORKSPACE_AUTHORITY_INVALID");

    let auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 4,
            prev_hash: auth1_hash,
            signer_user_id: owner.user_id.clone(),
            issued_at: now_ts + 1,
            members: members_all.clone(),
        },
        &rsk_owner,
    )
    .unwrap();
    let auth2_hash = hash_workspace_authority_statement(&auth2).unwrap();
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &owner,
        Some(&dev_owner),
        Some(&authority_statement_to_json(&auth2)),
    )
    .await;
    assert_eq!(st, 201, "authority_seq=2 failed: {body}");

    // 4. First commitment at wk_version = 4 with prev_commitment_hash = [0; 32] accepted;
    //    wk_version = 5 with [0; 32] rejected; wk_version = 5 with prev_hash accepted.
    let wkek4 = gen_wkek();
    let comm4 = build_signed_commitment(
        &wkek4,
        ws,
        4,
        [0u8; 32],
        2,
        auth2_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_owner, &dev_bob, &dev_carol],
        &owner.user_id,
        1,
        1,
        Some(&dev_owner.device_id),
        &dev_owner.dsk,
        now_ts + 2,
    );
    let comm4_hash = hash_wkek_epoch_commitment(&comm4).unwrap();
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/keys/rotate",
        &owner,
        Some(&dev_owner),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_mig_v4",
            "new_key_version": 4,
            "device_id": dev_owner.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek4, &dev_owner, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 4, false),
                build_wrapped_envelope_json(&wkek4, &dev_bob, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 4, false),
                build_wrapped_envelope_json(&wkek4, &dev_carol, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 4, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm4),
        })),
    )
    .await;
    assert_eq!(st, 200, "rotate v4 with [0;32] prev_hash failed: {body}");

    let wkek5 = gen_wkek();
    let comm5_bad = build_signed_commitment(
        &wkek5,
        ws,
        5,
        [0u8; 32],
        2,
        auth2_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_owner, &dev_bob, &dev_carol],
        &owner.user_id,
        1,
        1,
        Some(&dev_owner.device_id),
        &dev_owner.dsk,
        now_ts + 3,
    );
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/keys/rotate",
        &owner,
        Some(&dev_owner),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_mig_v5_bad",
            "new_key_version": 5,
            "device_id": dev_owner.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek5, &dev_owner, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
                build_wrapped_envelope_json(&wkek5, &dev_bob, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
                build_wrapped_envelope_json(&wkek5, &dev_carol, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm5_bad),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(body["error"]["code"], "WKEK_COMMITMENT_INVALID");

    let comm5 = build_signed_commitment(
        &wkek5,
        ws,
        5,
        comm4_hash,
        2,
        auth2_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_owner, &dev_bob, &dev_carol],
        &owner.user_id,
        1,
        1,
        Some(&dev_owner.device_id),
        &dev_owner.dsk,
        now_ts + 4,
    );
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/keys/rotate",
        &owner,
        Some(&dev_owner),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_mig_v5",
            "new_key_version": 5,
            "device_id": dev_owner.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek5, &dev_owner, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
                build_wrapped_envelope_json(&wkek5, &dev_bob, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
                build_wrapped_envelope_json(&wkek5, &dev_carol, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm5),
        })),
    )
    .await;
    assert_eq!(st, 200, "rotate v5 with comm4_hash failed: {body}");

    // 5. Unchanged-member post-root/reset survivability:
    //    Reset Carol's root key; Owner advances authority_seq=3 removing Bob while keeping Carol's
    //    previously pinned RPK_carol intact -> must succeed (201 Created).
    let rsk_carol_new = gen_ed25519();
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        "/v1/identity/root/reset",
        &gadmin,
        Some(&gadmin_dev),
        Some(&json!({
            "user_id": carol.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_carol_new.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200, "root/reset carol failed: {body}");

    let mut members_without_bob: Vec<WorkspaceAuthorityMember> = members_all
        .into_iter()
        .filter(|m| m.user_id != bob.user_id)
        .collect();
    members_without_bob.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth3 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 3,
            genesis_wk_version: 4,
            prev_hash: auth2_hash,
            signer_user_id: owner.user_id.clone(),
            issued_at: now_ts + 5,
            members: members_without_bob,
        },
        &rsk_owner,
    )
    .unwrap();
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &owner,
        Some(&dev_owner),
        Some(&authority_statement_to_json(&auth3)),
    )
    .await;
    assert_eq!(
        st, 201,
        "unchanged member after root/reset must survive authority_seq+1: {body}"
    );

    // 6. Resource-scoped non-manifest role continues working after workspace-level legacy lockout
    //    under VEIL_REQUIRE_SIGNED_ROSTERS=false AND VEIL_REQUIRE_SIGNED_ROSTERS=true!
    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &gadmin,
        Some(&gadmin_dev),
        Some(&json!({ "user_id": outsider.user_id, "role": "viewer" })),
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(body["error"]["code"], "SIGNED_AUTHORITY_REQUIRED");

    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &gadmin,
        Some(&gadmin_dev),
        Some(&json!({
            "user_id": outsider.user_id,
            "resource_id": "res_doc_1",
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(
        st, 201,
        "resource-scoped role grant must succeed under signed authority (flag=false): {body}"
    );

    let (st, body) = send_dpop_json(
        &server,
        reqwest::Method::DELETE,
        &format!(
            "/v1/policies/{ws}/roles/{}?resource_id=res_doc_1",
            outsider.user_id
        ),
        &gadmin,
        Some(&gadmin_dev),
        None,
    )
    .await;
    assert_eq!(
        st, 200,
        "resource-scoped role revoke must succeed under signed authority (flag=false): {body}"
    );

    // Now repeat resource-scoped survival under VEIL_REQUIRE_SIGNED_ROSTERS=true!
    let strict_srv = spawn_in_memory_server(true, false).await;
    let s_admin = bootstrap_admin(&strict_srv, "sadmin_res@veil.test", "SAdmin!Res99").await;
    let s_admin_dev = enroll_v3_device(&strict_srv, &s_admin, "dev_sadmin_res", true).await;
    let s_user =
        register_and_enroll_user(&strict_srv, "suser_res@veil.test", "SUser!Res9999").await;
    let ws_strict = "ws_strict_res_scope";

    let (st, body) = send_dpop_json(
        &strict_srv,
        reqwest::Method::POST,
        &format!("/v1/policies/{ws_strict}/roles"),
        &s_admin,
        Some(&s_admin_dev),
        Some(&json!({ "user_id": s_user.user_id, "role": "viewer" })),
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(body["error"]["code"], "SIGNED_AUTHORITY_REQUIRED");

    let (st, body) = send_dpop_json(
        &strict_srv,
        reqwest::Method::POST,
        &format!("/v1/policies/{ws_strict}/roles"),
        &s_admin,
        Some(&s_admin_dev),
        Some(&json!({
            "user_id": s_user.user_id,
            "resource_id": "res_doc_1",
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(
        st, 201,
        "resource-scoped role grant must succeed when VEIL_REQUIRE_SIGNED_ROSTERS=true: {body}"
    );

    let (st, body) = send_dpop_json(
        &strict_srv,
        reqwest::Method::DELETE,
        &format!(
            "/v1/policies/{ws_strict}/roles/{}?resource_id=res_doc_1",
            s_user.user_id
        ),
        &s_admin,
        Some(&s_admin_dev),
        None,
    )
    .await;
    assert_eq!(
        st, 200,
        "resource-scoped role revoke must succeed when VEIL_REQUIRE_SIGNED_ROSTERS=true: {body}"
    );
}

fn assert_no_deadlock_or_internal<T: std::fmt::Debug>(res: &Result<T, ServerError>, context: &str) {
    if let Err(err) = res {
        let msg = format!("{err:?}");
        assert!(
            !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
            "{context}: PostgreSQL 40P01 deadlock detected: {msg}"
        );
        assert!(
            !matches!(err, ServerError::Internal(_)),
            "{context}: unexpected ServerError::Internal: {msg}"
        );
    }
}

fn make_store_account(user_id: &str, username: &str, now: DateTime<Utc>) -> AccountRecord {
    AccountRecord {
        user_id: UserId::new(user_id).unwrap(),
        username: username.to_owned(),
        password_hash: "$argon2id$v=19$m=8192,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g".to_owned(),
        role: AccountRole::User,
        status: AccountStatus::Active,
        credentials_version: 1,
        created_at: now,
        updated_at: now,
        status_changed_at: None,
    }
}

struct StressDevice {
    record: DevicePublicKeyRecord,
    kem: HybridClientKeyPair,
    dsk: Ed25519SigningKey,
}

impl StressDevice {
    fn generate(user_id: &str, device_id: &str, now: DateTime<Utc>) -> Self {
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
            status: DeviceKeyStatus::Active,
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
        workspace_id: &str,
        resource_id: &str,
        key_version: u32,
        secret: &SecretBuffer,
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
    let recs: Vec<WkekRecipientDevice> = recipients.iter().map(|d| d.wkek_recipient()).collect();
    let rec_hash = compute_recipient_devices_hash(&recs).unwrap();
    let key_comm = compute_wkek_key_commitment(
        wkek,
        ws,
        wk_version,
        &authority_hash,
        authority_seq,
        &rec_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &prev_commitment_hash,
    )
    .unwrap();
    let commitment = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: ws.to_owned(),
            wk_version,
            prev_commitment_hash,
            authority_seq,
            authority_statement_hash: authority_hash,
            wkek_key_commitment: key_comm,
            recipient_devices_hash: rec_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            signer_user_id: signer.record.user_id.as_str().to_owned(),
            signer_root_generation,
            signer_roster_seq,
            signer_device_id: Some(signer.record.device_id.as_str().to_owned()),
            issued_at: now.timestamp(),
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
        require_strict_pq: false,
        now,
    }
}

#[tokio::test]
async fn story_184_in_memory_lock_dag_multi_task_concurrency_stress() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (identity, policy, kv) =
            InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
        let identity = Arc::new(identity);
        let policy = Arc::new(policy);
        let kv = Arc::new(kv);
        let base_now = DateTime::from_timestamp(1_770_100_000, 0).unwrap();

        for round in 0u64..8 {
            let now = base_now + TimeDelta::seconds(i64::try_from(round * 10).unwrap());
            let suffix = format!(
                "mem_dag_r{round}_{}",
                &Uuid::new_v4().simple().to_string()[..6]
            );
            let alice_id = format!("usr_alice_{suffix}");
            let bob_id = format!("usr_bob_{suffix}");
            let ws_id = format!("ws_{suffix}");

            identity
                .create_account(make_store_account(
                    &alice_id,
                    &format!("a_{suffix}@v.t"),
                    now,
                ))
                .await
                .unwrap();
            identity
                .create_account(make_store_account(&bob_id, &format!("b_{suffix}@v.t"), now))
                .await
                .unwrap();

            let dev_a1 = StressDevice::generate(&alice_id, &format!("dev_a1_{suffix}"), now);
            let dev_b1 = StressDevice::generate(&bob_id, &format!("dev_b1_{suffix}"), now);
            kv.register_device_key(dev_a1.record.clone()).await.unwrap();
            kv.register_device_key(dev_b1.record.clone()).await.unwrap();

            let rsk_a = gen_ed25519();
            let rsk_b = gen_ed25519();
            let gen_a = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: alice_id.clone(),
                    root_generation: 1,
                    roster_seq: 1,
                    prev_hash: [0u8; 32],
                    issued_at: now.timestamp(),
                    entries: vec![dev_a1.roster_entry(RosterDeviceStatus::Active, None)],
                },
                &rsk_a,
            )
            .unwrap();
            let gen_a_hash = hash_device_roster_statement(&gen_a).unwrap();
            kv.register_account_root_identity(RegisterAccountRootRequest {
                user_id: UserId::new(&alice_id).unwrap(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                root_signing_pk_ed25519: *rsk_a.verifying_key().unwrap().as_bytes(),
                pq_signing_pk: None,
                canonical_payload: encode_device_roster_transcript(&gen_a).unwrap(),
                statement_hash: gen_a_hash,
                genesis_statement: gen_a,
                now,
            })
            .await
            .unwrap();

            let gen_b = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: bob_id.clone(),
                    root_generation: 1,
                    roster_seq: 1,
                    prev_hash: [0u8; 32],
                    issued_at: now.timestamp(),
                    entries: vec![dev_b1.roster_entry(RosterDeviceStatus::Active, None)],
                },
                &rsk_b,
            )
            .unwrap();
            let gen_b_hash = hash_device_roster_statement(&gen_b).unwrap();
            kv.register_account_root_identity(RegisterAccountRootRequest {
                user_id: UserId::new(&bob_id).unwrap(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                root_signing_pk_ed25519: *rsk_b.verifying_key().unwrap().as_bytes(),
                pq_signing_pk: None,
                canonical_payload: encode_device_roster_transcript(&gen_b).unwrap(),
                statement_hash: gen_b_hash,
                genesis_statement: gen_b,
                now,
            })
            .await
            .unwrap();

            // Enroll pending dev_a2 for roster activation race.
            let dev_a2 = StressDevice::generate(&alice_id, &format!("dev_a2_{suffix}"), now);
            kv.register_device_key(dev_a2.record.clone()).await.unwrap();

            let mut members1 = vec![
                WorkspaceAuthorityMember {
                    user_id: alice_id.clone(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
                },
                WorkspaceAuthorityMember {
                    user_id: bob_id.clone(),
                    role: WorkspaceAuthorityRole::Editor,
                    member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
                },
            ];
            members1.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
            let auth1 = sign_workspace_authority_statement(
                UnsignedWorkspaceAuthorityStatement {
                    workspace_id: ws_id.clone(),
                    authority_seq: 1,
                    genesis_wk_version: 1,
                    prev_hash: [0u8; 32],
                    signer_user_id: alice_id.clone(),
                    issued_at: now.timestamp(),
                    members: members1,
                },
                &rsk_a,
            )
            .unwrap();
            let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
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
            policy
                .append_workspace_authority_statement(AppendWorkspaceAuthorityRequest {
                    workspace_id: WorkspaceId::new(&ws_id).unwrap(),
                    caller_user_id: UserId::new(&alice_id).unwrap(),
                    canonical_payload: encode_workspace_authority_transcript(&auth1).unwrap(),
                    statement_hash: auth1_hash,
                    statement: auth1,
                    now,
                })
                .await
                .unwrap();

            let wkek1 = gen_wkek();
            let manifest_rec = make_store_resource(
                &ws_id,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                &format!("blob_m1_{suffix}"),
                &alice_id,
                now,
            );
            kv.create_opaque_resource(manifest_rec).await.unwrap();
            kv.store_wrapped_envelope(dev_a1.wrap_envelope(
                &ws_id,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                1,
                &wkek1,
                now,
            ))
            .await
            .unwrap();
            kv.store_wrapped_envelope(dev_b1.wrap_envelope(
                &ws_id,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                1,
                &wkek1,
                now,
            ))
            .await
            .unwrap();

            let barrier = Arc::new(Barrier::new(7));

            // Task 1: store_wkek_epoch_commitment
            let t1 = {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let ws_obj = WorkspaceId::new(&ws_id).unwrap();
                let sub = make_store_commitment_submission(
                    &wkek1,
                    &ws_id,
                    1,
                    [0u8; 32],
                    1,
                    auth1_hash,
                    &[&dev_a1, &dev_b1],
                    &dev_a1,
                    1,
                    1,
                    now + TimeDelta::seconds(1),
                );
                tokio::spawn(async move {
                    b.wait().await;
                    let res = kv.store_wkek_epoch_commitment(&ws_obj, sub).await;
                    assert_no_deadlock_or_internal(&res, "mem store_wkek_epoch_commitment");
                })
            };

            // Task 2: append_device_roster_statement (activate dev_a2)
            let t2 = {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let mut entries = vec![
                    dev_a1.roster_entry(RosterDeviceStatus::Active, None),
                    dev_a2.roster_entry(RosterDeviceStatus::Active, None),
                ];
                entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
                let stmt = sign_device_roster_statement(
                    UnsignedDeviceRosterStatement {
                        user_id: alice_id.clone(),
                        root_generation: 1,
                        roster_seq: 2,
                        prev_hash: gen_a_hash,
                        issued_at: now.timestamp() + 1,
                        entries,
                    },
                    &rsk_a,
                )
                .unwrap();
                let req = AppendDeviceRosterRequest {
                    user_id: UserId::new(&alice_id).unwrap(),
                    caller_device_id: dev_a1.record.device_id.clone(),
                    pending_recovery: None,
                    canonical_payload: encode_device_roster_transcript(&stmt).unwrap(),
                    statement_hash: hash_device_roster_statement(&stmt).unwrap(),
                    statement: stmt,
                    now: now + TimeDelta::seconds(1),
                };
                tokio::spawn(async move {
                    b.wait().await;
                    let res = kv.append_device_roster_statement(req).await;
                    assert_no_deadlock_or_internal(&res, "mem append_device_roster_statement");
                })
            };

            // Task 3: register_device_key (dev_a3)
            let t3 = {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let dev_a3 = StressDevice::generate(&alice_id, &format!("dev_a3_{suffix}"), now);
                tokio::spawn(async move {
                    b.wait().await;
                    let res = kv.register_device_key(dev_a3.record).await;
                    assert_no_deadlock_or_internal(&res, "mem register_device_key");
                })
            };

            // Task 4: append_workspace_authority_statement (remove bob)
            let t4 = {
                let b = Arc::clone(&barrier);
                let policy = Arc::clone(&policy);
                let auth2 = sign_workspace_authority_statement(
                    UnsignedWorkspaceAuthorityStatement {
                        workspace_id: ws_id.clone(),
                        authority_seq: 2,
                        genesis_wk_version: 1,
                        prev_hash: auth1_hash,
                        signer_user_id: alice_id.clone(),
                        issued_at: now.timestamp() + 1,
                        members: vec![WorkspaceAuthorityMember {
                            user_id: alice_id.clone(),
                            role: WorkspaceAuthorityRole::Owner,
                            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
                        }],
                    },
                    &rsk_a,
                )
                .unwrap();
                let req = AppendWorkspaceAuthorityRequest {
                    workspace_id: WorkspaceId::new(&ws_id).unwrap(),
                    caller_user_id: UserId::new(&alice_id).unwrap(),
                    canonical_payload: encode_workspace_authority_transcript(&auth2).unwrap(),
                    statement_hash: hash_workspace_authority_statement(&auth2).unwrap(),
                    statement: auth2,
                    now: now + TimeDelta::seconds(1),
                };
                tokio::spawn(async move {
                    b.wait().await;
                    let res = policy.append_workspace_authority_statement(req).await;
                    assert_no_deadlock_or_internal(
                        &res,
                        "mem append_workspace_authority_statement",
                    );
                })
            };

            // Task 5: rotate_resource_keys_with_commitment
            let t5 = {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let ws_obj = WorkspaceId::new(&ws_id).unwrap();
                let res_obj = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
                let wkek2 = gen_wkek();
                let envs = vec![
                    dev_a1.wrap_envelope(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, &wkek2, now),
                    dev_b1.wrap_envelope(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, &wkek2, now),
                ];
                let blob2 = BlobId::new(format!("blob_m2_{suffix}")).unwrap();
                tokio::spawn(async move {
                    b.wait().await;
                    let res = kv
                        .rotate_resource_keys_with_commitment(
                            &ws_obj,
                            &res_obj,
                            blob2,
                            2,
                            Some(1),
                            envs,
                            false,
                            None,
                            false,
                            now + TimeDelta::seconds(1),
                        )
                        .await;
                    assert_no_deadlock_or_internal(
                        &res,
                        "mem rotate_resource_keys_with_commitment",
                    );
                })
            };

            // Task 6: reset_account_root_identity (bob)
            let t6 = {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let rsk_b2 = gen_ed25519();
                let req = ResetAccountRootRequest {
                    user_id: UserId::new(&bob_id).unwrap(),
                    signature_algorithm: SigningAlgorithm::Ed25519,
                    new_root_signing_pk_ed25519: *rsk_b2.verifying_key().unwrap().as_bytes(),
                    new_pq_signing_pk: None,
                    now: now + TimeDelta::seconds(1),
                };
                tokio::spawn(async move {
                    b.wait().await;
                    let res = kv.reset_account_root_identity(req).await;
                    assert_no_deadlock_or_internal(&res, "mem reset_account_root_identity");
                })
            };

            // Task 7: revoke_device_key (dev_b1)
            let t7 = {
                let b = Arc::clone(&barrier);
                let kv = Arc::clone(&kv);
                let dev_b1_id = dev_b1.record.device_id.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    let res = kv
                        .revoke_device_key(&dev_b1_id, now + TimeDelta::seconds(1))
                        .await;
                    assert_no_deadlock_or_internal(&res, "mem revoke_device_key");
                })
            };

            t1.await.unwrap();
            t2.await.unwrap();
            t3.await.unwrap();
            t4.await.unwrap();
            t5.await.unwrap();
            t6.await.unwrap();
            t7.await.unwrap();
        }
    })
    .await
    .expect("InMemory Lock DAG concurrency stress timed out (potential lock inversion)");
}

async fn connect_and_migrate_pg_stress_stores() -> (
    Arc<PostgresIdentityStore>,
    Arc<PostgresPolicyStore>,
    Arc<PostgresKeyVaultStore>,
) {
    let db_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .expect("VEIL_TEST_DATABASE_URL must be set for live PostgreSQL 16 verification");
    let pool = PgPoolOptions::new()
        .max_connections(24)
        .connect(&db_url)
        .await
        .expect("connect to Postgres");
    let identity = Arc::new(PostgresIdentityStore::new(pool.clone()));
    identity.migrate().await.expect("run migrations");
    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let kv = Arc::new(PostgresKeyVaultStore::new(pool));
    (identity, policy, kv)
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn story_184_pg_stress_wkek_commitment_vs_roster_activation_zero_40p01() {
    let (identity, policy, kv) = connect_and_migrate_pg_stress_stores().await;
    let base_now = DateTime::from_timestamp(1_770_200_000, 0).unwrap();

    for round in 0u64..24 {
        let now = base_now + TimeDelta::seconds(i64::try_from(round * 10).unwrap());
        let suffix = format!(
            "pg_wkek_ros_r{round}_{}",
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let alice_id = format!("usr_a_{suffix}");
        let ws_id = format!("ws_{suffix}");

        identity
            .create_account(make_store_account(
                &alice_id,
                &format!("a_{suffix}@veil.test"),
                now,
            ))
            .await
            .unwrap();
        let dev_a1 = StressDevice::generate(&alice_id, &format!("dev_a1_{suffix}"), now);
        kv.register_device_key(dev_a1.record.clone()).await.unwrap();

        let rsk_a = gen_ed25519();
        let gen_a = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: alice_id.clone(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: now.timestamp(),
                entries: vec![dev_a1.roster_entry(RosterDeviceStatus::Active, None)],
            },
            &rsk_a,
        )
        .unwrap();
        let gen_a_hash = hash_device_roster_statement(&gen_a).unwrap();
        kv.register_account_root_identity(RegisterAccountRootRequest {
            user_id: UserId::new(&alice_id).unwrap(),
            signature_algorithm: SigningAlgorithm::Ed25519,
            root_signing_pk_ed25519: *rsk_a.verifying_key().unwrap().as_bytes(),
            pq_signing_pk: None,
            canonical_payload: encode_device_roster_transcript(&gen_a).unwrap(),
            statement_hash: gen_a_hash,
            genesis_statement: gen_a,
            now,
        })
        .await
        .unwrap();

        // Enroll pending_approval dev_a2 (activated with 0 revocations -> no L2 manifest lock).
        let dev_a2 = StressDevice::generate(&alice_id, &format!("dev_a2_{suffix}"), now);
        let registered_a2 = kv.register_device_key(dev_a2.record.clone()).await.unwrap();
        assert_eq!(registered_a2.status, DeviceKeyStatus::PendingApproval);

        let auth1 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_id.clone(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: alice_id.clone(),
                issued_at: now.timestamp(),
                members: vec![WorkspaceAuthorityMember {
                    user_id: alice_id.clone(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
                }],
            },
            &rsk_a,
        )
        .unwrap();
        let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
        policy
            .append_workspace_authority_statement(AppendWorkspaceAuthorityRequest {
                workspace_id: WorkspaceId::new(&ws_id).unwrap(),
                caller_user_id: UserId::new(&alice_id).unwrap(),
                canonical_payload: encode_workspace_authority_transcript(&auth1).unwrap(),
                statement_hash: auth1_hash,
                statement: auth1,
                now,
            })
            .await
            .unwrap();

        let wkek1 = gen_wkek();
        kv.create_opaque_resource(make_store_resource(
            &ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &format!("blob_m1_{suffix}"),
            &alice_id,
            now,
        ))
        .await
        .unwrap();
        kv.store_wrapped_envelope(dev_a1.wrap_envelope(
            &ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            1,
            &wkek1,
            now,
        ))
        .await
        .unwrap();

        let barrier = Arc::new(Barrier::new(2));

        let t_commit = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_obj = WorkspaceId::new(&ws_id).unwrap();
            let sub = make_store_commitment_submission(
                &wkek1,
                &ws_id,
                1,
                [0u8; 32],
                1,
                auth1_hash,
                &[&dev_a1],
                &dev_a1,
                1,
                1,
                now + TimeDelta::seconds(1),
            );
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.store_wkek_epoch_commitment(&ws_obj, sub).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("round {round} store_wkek_epoch_commitment"),
                );
                res
            })
        };

        let t_roster = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let mut entries = vec![
                dev_a1.roster_entry(RosterDeviceStatus::Active, None),
                dev_a2.roster_entry(RosterDeviceStatus::Active, None),
            ];
            entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
            let stmt = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: alice_id.clone(),
                    root_generation: 1,
                    roster_seq: 2,
                    prev_hash: gen_a_hash,
                    issued_at: now.timestamp() + 1,
                    entries,
                },
                &rsk_a,
            )
            .unwrap();
            let req = AppendDeviceRosterRequest {
                user_id: UserId::new(&alice_id).unwrap(),
                caller_device_id: dev_a1.record.device_id.clone(),
                pending_recovery: None,
                canonical_payload: encode_device_roster_transcript(&stmt).unwrap(),
                statement_hash: hash_device_roster_statement(&stmt).unwrap(),
                statement: stmt,
                now: now + TimeDelta::seconds(1),
            };
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.append_device_roster_statement(req).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("round {round} append_device_roster_statement"),
                );
                res
            })
        };

        let r_c = t_commit.await.unwrap();
        let r_r = t_roster.await.unwrap();
        assert!(
            r_c.is_ok(),
            "round {round}: store_wkek_epoch_commitment should succeed: {r_c:?}"
        );
        assert!(
            r_r.is_ok(),
            "round {round}: append_device_roster_statement should succeed: {r_r:?}"
        );
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn story_184_pg_stress_non_manifest_envelopes_vs_root_reset_and_roster_zero_40p01() {
    let (identity, _policy, kv) = connect_and_migrate_pg_stress_stores().await;
    let base_now = DateTime::from_timestamp(1_770_300_000, 0).unwrap();

    for round in 0u64..24 {
        let now = base_now + TimeDelta::seconds(i64::try_from(round * 10).unwrap());
        let suffix = format!(
            "pg_nonman_r{round}_{}",
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let alice_id = format!("usr_a_{suffix}");
        let ws_id = format!("ws_{suffix}");
        let doc_rot_id = format!("doc_rot_{suffix}");
        let doc_share_id = format!("doc_share_{suffix}");

        identity
            .create_account(make_store_account(
                &alice_id,
                &format!("a_{suffix}@veil.test"),
                now,
            ))
            .await
            .unwrap();
        let dev_a1 = StressDevice::generate(&alice_id, &format!("dev_a1_{suffix}"), now);
        let dev_a2 = StressDevice::generate(&alice_id, &format!("dev_a2_{suffix}"), now);
        kv.register_device_key(dev_a1.record.clone()).await.unwrap();
        kv.register_device_key(dev_a2.record.clone()).await.unwrap();

        let rsk_a = gen_ed25519();
        let mut gen_entries = vec![
            dev_a1.roster_entry(RosterDeviceStatus::Active, None),
            dev_a2.roster_entry(RosterDeviceStatus::Active, None),
        ];
        gen_entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
        let gen_a = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: alice_id.clone(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: now.timestamp(),
                entries: gen_entries,
            },
            &rsk_a,
        )
        .unwrap();
        let gen_a_hash = hash_device_roster_statement(&gen_a).unwrap();
        kv.register_account_root_identity(RegisterAccountRootRequest {
            user_id: UserId::new(&alice_id).unwrap(),
            signature_algorithm: SigningAlgorithm::Ed25519,
            root_signing_pk_ed25519: *rsk_a.verifying_key().unwrap().as_bytes(),
            pq_signing_pk: None,
            canonical_payload: encode_device_roster_transcript(&gen_a).unwrap(),
            statement_hash: gen_a_hash,
            genesis_statement: gen_a,
            now,
        })
        .await
        .unwrap();

        let dev_a3 = StressDevice::generate(&alice_id, &format!("dev_a3_{suffix}"), now);
        kv.register_device_key(dev_a3.record.clone()).await.unwrap();

        let dek1 = gen_wkek();
        kv.create_resource_with_envelopes(
            make_store_resource(
                &ws_id,
                &doc_rot_id,
                &format!("b_rot1_{suffix}"),
                &alice_id,
                now,
            ),
            vec![dev_a1.wrap_envelope(&ws_id, &doc_rot_id, 1, &dek1, now)],
        )
        .await
        .unwrap();
        kv.create_resource_with_envelopes(
            make_store_resource(
                &ws_id,
                &doc_share_id,
                &format!("b_sh1_{suffix}"),
                &alice_id,
                now,
            ),
            vec![dev_a1.wrap_envelope(&ws_id, &doc_share_id, 1, &dek1, now)],
        )
        .await
        .unwrap();

        let barrier = Arc::new(Barrier::new(4));

        // Task 1: non-manifest rotate_resource_keys
        let t_rot = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_obj = WorkspaceId::new(&ws_id).unwrap();
            let res_obj = ResourceId::new(&doc_rot_id).unwrap();
            let dek2 = gen_wkek();
            let env2 = dev_a1.wrap_envelope(&ws_id, &doc_rot_id, 2, &dek2, now);
            let blob2 = BlobId::new(format!("b_rot2_{suffix}")).unwrap();
            tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .rotate_resource_keys(
                        &ws_obj,
                        &res_obj,
                        blob2,
                        2,
                        Some(1),
                        vec![env2],
                        false,
                        now + TimeDelta::seconds(1),
                    )
                    .await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("round {round} non-manifest rotate_resource_keys"),
                );
            })
        };

        // Task 2: non-manifest store_wrapped_envelopes_batch
        let t_share = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_obj = WorkspaceId::new(&ws_id).unwrap();
            let res_obj = ResourceId::new(&doc_share_id).unwrap();
            let env_sh = dev_a2.wrap_envelope(&ws_id, &doc_share_id, 1, &dek1, now);
            tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .store_wrapped_envelopes_batch(&ws_obj, &res_obj, vec![env_sh], false)
                    .await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("round {round} non-manifest store_wrapped_envelopes_batch"),
                );
            })
        };

        // Task 3: append_device_roster_statement (activate dev_a3)
        let t_roster = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let mut entries = vec![
                dev_a1.roster_entry(RosterDeviceStatus::Active, None),
                dev_a2.roster_entry(RosterDeviceStatus::Active, None),
                dev_a3.roster_entry(RosterDeviceStatus::Active, None),
            ];
            entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
            let stmt = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: alice_id.clone(),
                    root_generation: 1,
                    roster_seq: 2,
                    prev_hash: gen_a_hash,
                    issued_at: now.timestamp() + 1,
                    entries,
                },
                &rsk_a,
            )
            .unwrap();
            let req = AppendDeviceRosterRequest {
                user_id: UserId::new(&alice_id).unwrap(),
                caller_device_id: dev_a1.record.device_id.clone(),
                pending_recovery: None,
                canonical_payload: encode_device_roster_transcript(&stmt).unwrap(),
                statement_hash: hash_device_roster_statement(&stmt).unwrap(),
                statement: stmt,
                now: now + TimeDelta::seconds(1),
            };
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.append_device_roster_statement(req).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("round {round} append_device_roster_statement"),
                );
            })
        };

        // Task 4: reset_account_root_identity (alternate rounds vs concurrent every round)
        let t_reset = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let rsk_new = gen_ed25519();
            let req = ResetAccountRootRequest {
                user_id: UserId::new(&alice_id).unwrap(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                new_root_signing_pk_ed25519: *rsk_new.verifying_key().unwrap().as_bytes(),
                new_pq_signing_pk: None,
                now: now + TimeDelta::seconds(1),
            };
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.reset_account_root_identity(req).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("round {round} reset_account_root_identity"),
                );
            })
        };

        t_rot.await.unwrap();
        t_share.await.unwrap();
        t_roster.await.unwrap();
        t_reset.await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn story_184_pg_stress_multi_way_story3_chaos_zero_40p01() {
    let (identity, policy, kv) = connect_and_migrate_pg_stress_stores().await;
    let base_now = DateTime::from_timestamp(1_770_400_000, 0).unwrap();

    for round in 0u64..12 {
        let now = base_now + TimeDelta::seconds(i64::try_from(round * 10).unwrap());
        let suffix = format!(
            "pg_chaos_r{round}_{}",
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let alice_id = format!("usr_a_{suffix}");
        let bob_id = format!("usr_b_{suffix}");
        let ws_id = format!("ws_{suffix}");

        identity
            .create_account(make_store_account(
                &alice_id,
                &format!("a_{suffix}@veil.test"),
                now,
            ))
            .await
            .unwrap();
        identity
            .create_account(make_store_account(
                &bob_id,
                &format!("b_{suffix}@veil.test"),
                now,
            ))
            .await
            .unwrap();

        let dev_a1 = StressDevice::generate(&alice_id, &format!("dev_a1_{suffix}"), now);
        let dev_a2 = StressDevice::generate(&alice_id, &format!("dev_a2_{suffix}"), now);
        let dev_b1 = StressDevice::generate(&bob_id, &format!("dev_b1_{suffix}"), now);
        kv.register_device_key(dev_a1.record.clone()).await.unwrap();
        kv.register_device_key(dev_a2.record.clone()).await.unwrap();
        kv.register_device_key(dev_b1.record.clone()).await.unwrap();

        let rsk_a = gen_ed25519();
        let rsk_b = gen_ed25519();
        let mut gen_a_entries = vec![
            dev_a1.roster_entry(RosterDeviceStatus::Active, None),
            dev_a2.roster_entry(RosterDeviceStatus::Active, None),
        ];
        gen_a_entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
        let gen_a = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: alice_id.clone(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: now.timestamp(),
                entries: gen_a_entries,
            },
            &rsk_a,
        )
        .unwrap();
        let gen_a_hash = hash_device_roster_statement(&gen_a).unwrap();
        kv.register_account_root_identity(RegisterAccountRootRequest {
            user_id: UserId::new(&alice_id).unwrap(),
            signature_algorithm: SigningAlgorithm::Ed25519,
            root_signing_pk_ed25519: *rsk_a.verifying_key().unwrap().as_bytes(),
            pq_signing_pk: None,
            canonical_payload: encode_device_roster_transcript(&gen_a).unwrap(),
            statement_hash: gen_a_hash,
            genesis_statement: gen_a,
            now,
        })
        .await
        .unwrap();

        let gen_b = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: bob_id.clone(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: now.timestamp(),
                entries: vec![dev_b1.roster_entry(RosterDeviceStatus::Active, None)],
            },
            &rsk_b,
        )
        .unwrap();
        let gen_b_hash = hash_device_roster_statement(&gen_b).unwrap();
        kv.register_account_root_identity(RegisterAccountRootRequest {
            user_id: UserId::new(&bob_id).unwrap(),
            signature_algorithm: SigningAlgorithm::Ed25519,
            root_signing_pk_ed25519: *rsk_b.verifying_key().unwrap().as_bytes(),
            pq_signing_pk: None,
            canonical_payload: encode_device_roster_transcript(&gen_b).unwrap(),
            statement_hash: gen_b_hash,
            genesis_statement: gen_b,
            now,
        })
        .await
        .unwrap();

        let mut members1 = vec![
            WorkspaceAuthorityMember {
                user_id: alice_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            },
            WorkspaceAuthorityMember {
                user_id: bob_id.clone(),
                role: WorkspaceAuthorityRole::Editor,
                member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
            },
        ];
        members1.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
        let auth1 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_id.clone(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: alice_id.clone(),
                issued_at: now.timestamp(),
                members: members1,
            },
            &rsk_a,
        )
        .unwrap();
        let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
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
        policy
            .append_workspace_authority_statement(AppendWorkspaceAuthorityRequest {
                workspace_id: WorkspaceId::new(&ws_id).unwrap(),
                caller_user_id: UserId::new(&alice_id).unwrap(),
                canonical_payload: encode_workspace_authority_transcript(&auth1).unwrap(),
                statement_hash: auth1_hash,
                statement: auth1,
                now,
            })
            .await
            .unwrap();

        let wkek1 = gen_wkek();
        kv.create_opaque_resource(make_store_resource(
            &ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &format!("blob_cm1_{suffix}"),
            &alice_id,
            now,
        ))
        .await
        .unwrap();
        for env in [
            dev_a1.wrap_envelope(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &wkek1, now),
            dev_a2.wrap_envelope(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &wkek1, now),
            dev_b1.wrap_envelope(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &wkek1, now),
        ] {
            kv.store_wrapped_envelope(env).await.unwrap();
        }

        let barrier = Arc::new(Barrier::new(8));

        // 1. reset_account_root_identity (bob)
        let t1 = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let rsk_b2 = gen_ed25519();
            let req = ResetAccountRootRequest {
                user_id: UserId::new(&bob_id).unwrap(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                new_root_signing_pk_ed25519: *rsk_b2.verifying_key().unwrap().as_bytes(),
                new_pq_signing_pk: None,
                now: now + TimeDelta::seconds(1),
            };
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.reset_account_root_identity(req).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("chaos r{round} reset_account_root_identity"),
                );
            })
        };

        // 2. append_device_roster_statement (revoking dev_a2 -> TOCTOU fixed-point retry path)
        let t2 = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let mut entries = vec![
                dev_a1.roster_entry(RosterDeviceStatus::Active, None),
                dev_a2.roster_entry(RosterDeviceStatus::Revoked, Some(now.timestamp() + 1)),
            ];
            entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
            let stmt = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: alice_id.clone(),
                    root_generation: 1,
                    roster_seq: 2,
                    prev_hash: gen_a_hash,
                    issued_at: now.timestamp() + 1,
                    entries,
                },
                &rsk_a,
            )
            .unwrap();
            let req = AppendDeviceRosterRequest {
                user_id: UserId::new(&alice_id).unwrap(),
                caller_device_id: dev_a1.record.device_id.clone(),
                pending_recovery: None,
                canonical_payload: encode_device_roster_transcript(&stmt).unwrap(),
                statement_hash: hash_device_roster_statement(&stmt).unwrap(),
                statement: stmt,
                now: now + TimeDelta::seconds(1),
            };
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.append_device_roster_statement(req).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("chaos r{round} append_device_roster_statement"),
                );
            })
        };

        // 3. append_workspace_authority_statement (remove bob)
        let t3 = {
            let b = Arc::clone(&barrier);
            let policy = Arc::clone(&policy);
            let auth2 = sign_workspace_authority_statement(
                UnsignedWorkspaceAuthorityStatement {
                    workspace_id: ws_id.clone(),
                    authority_seq: 2,
                    genesis_wk_version: 1,
                    prev_hash: auth1_hash,
                    signer_user_id: alice_id.clone(),
                    issued_at: now.timestamp() + 1,
                    members: vec![WorkspaceAuthorityMember {
                        user_id: alice_id.clone(),
                        role: WorkspaceAuthorityRole::Owner,
                        member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
                    }],
                },
                &rsk_a,
            )
            .unwrap();
            let req = AppendWorkspaceAuthorityRequest {
                workspace_id: WorkspaceId::new(&ws_id).unwrap(),
                caller_user_id: UserId::new(&alice_id).unwrap(),
                canonical_payload: encode_workspace_authority_transcript(&auth2).unwrap(),
                statement_hash: hash_workspace_authority_statement(&auth2).unwrap(),
                statement: auth2,
                now: now + TimeDelta::seconds(1),
            };
            tokio::spawn(async move {
                b.wait().await;
                let res = policy.append_workspace_authority_statement(req).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("chaos r{round} append_workspace_authority_statement"),
                );
            })
        };

        // 4. store_wkek_epoch_commitment
        let t4 = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_obj = WorkspaceId::new(&ws_id).unwrap();
            let sub = make_store_commitment_submission(
                &wkek1,
                &ws_id,
                1,
                [0u8; 32],
                1,
                auth1_hash,
                &[&dev_a1, &dev_a2, &dev_b1],
                &dev_a1,
                1,
                1,
                now + TimeDelta::seconds(1),
            );
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.store_wkek_epoch_commitment(&ws_obj, sub).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("chaos r{round} store_wkek_epoch_commitment"),
                );
            })
        };

        // 5. register_device_key (alice pending device)
        let t5 = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let dev_a3 = StressDevice::generate(&alice_id, &format!("dev_a3_{suffix}"), now);
            tokio::spawn(async move {
                b.wait().await;
                let res = kv.register_device_key(dev_a3.record).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("chaos r{round} register_device_key"),
                );
            })
        };

        // 6. rotate_resource_keys_with_commitment
        let t6 = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let ws_obj = WorkspaceId::new(&ws_id).unwrap();
            let res_obj = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
            let wkek2 = gen_wkek();
            let envs = vec![
                dev_a1.wrap_envelope(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, &wkek2, now),
                dev_a2.wrap_envelope(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, &wkek2, now),
                dev_b1.wrap_envelope(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, &wkek2, now),
            ];
            let blob2 = BlobId::new(format!("blob_cm2_{suffix}")).unwrap();
            tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .rotate_resource_keys_with_commitment(
                        &ws_obj,
                        &res_obj,
                        blob2,
                        2,
                        Some(1),
                        envs,
                        false,
                        None,
                        false,
                        now + TimeDelta::seconds(1),
                    )
                    .await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("chaos r{round} rotate_resource_keys_with_commitment"),
                );
            })
        };

        // 7. revoke_device_key (dev_b1)
        let t7 = {
            let b = Arc::clone(&barrier);
            let kv = Arc::clone(&kv);
            let dev_b1_id = dev_b1.record.device_id.clone();
            tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .revoke_device_key(&dev_b1_id, now + TimeDelta::seconds(1))
                    .await;
                assert_no_deadlock_or_internal(&res, &format!("chaos r{round} revoke_device_key"));
            })
        };

        // 8. rotate_password_hash (alice)
        let t8 = {
            let b = Arc::clone(&barrier);
            let identity = Arc::clone(&identity);
            let rot = PasswordRotation {
                user_id: UserId::new(&alice_id).unwrap(),
                expected_credentials_version: 1,
                new_password_hash: "$argon2id$v=19$m=8192,t=1,p=1$bmV3c2FsdA$bmV3aGFzaA".to_owned(),
                keep_session_id: Uuid::new_v4(),
                step_up_assertion_id: None,
                now: now + TimeDelta::seconds(1),
            };
            tokio::spawn(async move {
                b.wait().await;
                let res = identity.rotate_password_hash(rot).await;
                assert_no_deadlock_or_internal(
                    &res,
                    &format!("chaos r{round} rotate_password_hash"),
                );
            })
        };

        t1.await.unwrap();
        t2.await.unwrap();
        t3.await.unwrap();
        t4.await.unwrap();
        t5.await.unwrap();
        t6.await.unwrap();
        t7.await.unwrap();
        t8.await.unwrap();
    }
}

// ============================================================================
// Tier 5 Adversarial Hardening Tests (B-1, B-2, B-4 — InMemory & Live PG Parity)
// ============================================================================

async fn run_t5_b1_fabricated_signer_root_generation_suite(server: &TestServer, suffix: &str) {
    let alice = register_and_enroll_user(
        server,
        &format!("t5_b1_gen_a_{suffix}@veil.test"),
        "Alice!T5Gen99",
    )
    .await;
    let dev_a1 = enroll_v3_device(server, &alice, &format!("dev_t5_gen_a1_{suffix}"), true).await;
    let rsk_a1 = gen_ed25519();
    register_root_for_user(server, &alice, &dev_a1, &rsk_a1).await;

    let ws = format!("ws_t5_gen_{suffix}");
    let now_ts = server.clock.now().timestamp();
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a1,
    )
    .unwrap();
    let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201, "authority genesis failed: {body}");

    let wkek1 = gen_wkek();

    // Case 1: Root-signed commitment (`signer_roster_seq == 0`) with fabricated `signer_root_generation = 999_999`
    let bogus_root_comm = build_signed_commitment(
        &wkek1,
        &ws,
        1,
        [0u8; 32],
        1,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &alice.user_id,
        999_999,
        0,
        None,
        &rsk_a1,
        now_ts,
    );
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "current_blob_id": format!("blob_t5_gen_r_{suffix}"),
            "key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&bogus_root_comm),
        })),
    )
    .await;
    assert_eq!(
        st, 400,
        "fabricated signer_root_generation (seq=0) must be rejected: {body}"
    );
    assert_eq!(body["error"]["code"], "WKEK_COMMITMENT_INVALID");

    // Case 2: Device-signed commitment (`signer_roster_seq == 1`) with fabricated `signer_root_generation = 999_999`
    let bogus_dev_comm = build_signed_commitment(
        &wkek1,
        &ws,
        1,
        [0u8; 32],
        1,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &alice.user_id,
        999_999,
        1,
        Some(&dev_a1.device_id),
        &dev_a1.dsk,
        now_ts,
    );
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "current_blob_id": format!("blob_t5_gen_d_{suffix}"),
            "key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&bogus_dev_comm),
        })),
    )
    .await;
    assert_eq!(
        st, 400,
        "fabricated signer_root_generation (seq=1) must be rejected: {body}"
    );
    assert_eq!(body["error"]["code"], "WKEK_COMMITMENT_INVALID");

    // Control: Genuine `signer_root_generation = 1` succeeds cleanly.
    let valid_comm = build_signed_commitment(
        &wkek1,
        &ws,
        1,
        [0u8; 32],
        1,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &alice.user_id,
        1,
        1,
        Some(&dev_a1.device_id),
        &dev_a1.dsk,
        now_ts,
    );
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "current_blob_id": format!("blob_t5_gen_ok_{suffix}"),
            "key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&valid_comm),
        })),
    )
    .await;
    assert_eq!(
        st, 201,
        "valid signer_root_generation=1 should succeed: {body}"
    );
}

#[tokio::test]
async fn t5_wkek_commitment_rejects_fabricated_signer_root_generation() {
    let server = spawn_in_memory_server(false, false).await;
    run_t5_b1_fabricated_signer_root_generation_suite(&server, "mem").await;
}

async fn run_t5_b1_b2_post_reset_revoked_and_superseded_rsk_suite(
    server: &TestServer,
    admin: &Actor,
    admin_dev: &EnrolledDevice,
    suffix: &str,
) {
    let alice = register_and_enroll_user(
        server,
        &format!("t5_reset_a_{suffix}@veil.test"),
        "Alice!T5Rst99",
    )
    .await;
    let bob_email = format!("t5_reset_b_{suffix}@veil.test");
    let bob_pw = "Bob!T5Rst9999";
    let bob = register_and_enroll_user(server, &bob_email, bob_pw).await;
    let eve = register_and_enroll_user(
        server,
        &format!("t5_reset_e_{suffix}@veil.test"),
        "Eve!T5Rst9999",
    )
    .await;

    let dev_a1 = enroll_v3_device(server, &alice, &format!("dev_t5_rst_a1_{suffix}"), true).await;
    let dev_b1 = enroll_v3_device(server, &bob, &format!("dev_t5_rst_b1_{suffix}"), true).await;
    let dev_e1 = enroll_v3_device(server, &eve, &format!("dev_t5_rst_e1_{suffix}"), true).await;

    let rsk_a1 = gen_ed25519();
    let rsk_b1 = gen_ed25519();
    let rsk_e1 = gen_ed25519();
    register_root_for_user(server, &alice, &dev_a1, &rsk_a1).await;
    register_root_for_user(server, &bob, &dev_b1, &rsk_b1).await;
    register_root_for_user(server, &eve, &dev_e1, &rsk_e1).await;

    let ws = format!("ws_t5_rst_{suffix}");
    let now_ts = server.clock.now().timestamp();
    let auth0 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a1,
    )
    .unwrap();
    let auth0_hash = hash_workspace_authority_statement(&auth0).unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&authority_statement_to_json(&auth0)),
    )
    .await;
    assert_eq!(st, 201, "authority seq=1 failed: {body}");

    let mut members_1 = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_b1.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members_1.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: auth0_hash,
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: members_1,
        },
        &rsk_a1,
    )
    .unwrap();
    let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201, "authority seq=2 failed: {body}");

    // Genesis manifest + WKEK commitment v1.
    let wkek1 = gen_wkek();
    let comm1 = build_signed_commitment(
        &wkek1,
        &ws,
        1,
        [0u8; 32],
        2,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1, &dev_b1],
        &alice.user_id,
        1,
        1,
        Some(&dev_a1.device_id),
        &dev_a1.dsk,
        now_ts,
    );
    let comm1_hash = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "current_blob_id": format!("blob_t5_rst_v1_{suffix}"),
            "key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201, "manifest v1 failed: {body}");

    // GlobalAdmin executes break-glass `POST /v1/identity/root/reset` on Bob (`RSK_b1 -> RSK_b2`, gen 2).
    let rsk_b2 = gen_ed25519();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        "/v1/identity/root/reset",
        admin,
        Some(admin_dev),
        Some(&json!({
            "user_id": bob.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_b2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200, "admin root reset failed: {body}");
    assert_eq!(body["root_identity"]["root_generation"], 2);

    // Bob logs in fresh, enrolls `dev_b2`, and activates `dev_b2` under gen2 `RSK_b2` (condition (a)).
    let bob_fresh =
        login_fresh_session_with_step_up(server, &bob_email, bob_pw, &bob.totp_secret, 31).await;
    let dev_b2 =
        enroll_v3_device(server, &bob_fresh, &format!("dev_t5_rst_b2_{suffix}"), true).await;
    assert_eq!(dev_b2.status, "pending_approval");
    let now_ts2 = server.clock.now().timestamp();
    let stmt_b2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: now_ts2,
            entries: vec![dev_b2.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_b2,
    )
    .unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        "/v1/identity/roster",
        &bob_fresh,
        Some(&dev_b2),
        Some(&roster_statement_to_json(&stmt_b2)),
    )
    .await;
    assert_eq!(st, 201, "Bob gen2 activation failed: {body}");

    // B-2 Attack: Compromised revoked `RSK_b1` attempts to append `authority_seq = 3` adding `eve` as Admin
    // BEFORE Owner Alice updates the workspace authority chain -> MUST fail with `400 WORKSPACE_AUTHORITY_INVALID`!
    let mut hijack_members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_b1.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: eve.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_e1.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    hijack_members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let hijack_auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: auth1_hash,
            signer_user_id: bob.user_id.clone(),
            issued_at: now_ts2,
            members: hijack_members,
        },
        &rsk_b1,
    )
    .unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &bob_fresh,
        Some(&dev_b2),
        Some(&authority_statement_to_json(&hijack_auth2)),
    )
    .await;
    assert_eq!(
        st, 400,
        "B-2: revoked RSK_b1 must be rejected on authority_seq=3: {body}"
    );
    assert_eq!(body["error"]["code"], "WORKSPACE_AUTHORITY_INVALID");

    // B-1 Pre-Rotation Attack: Revoked `RSK_b1` tries to mint active WKEK epoch v2 referencing `authority_seq = 2`.
    let wkek2 = gen_wkek();
    for tried_gen in [1u64, 2u64] {
        let poisoned_comm = build_signed_commitment(
            &wkek2,
            &ws,
            2,
            comm1_hash,
            2,
            auth1_hash,
            WkekWrapPosture::StrictPqHybrid,
            &[&dev_a1, &dev_b2],
            &bob.user_id,
            tried_gen,
            0,
            None,
            &rsk_b1,
            now_ts2,
        );
        let (st, body) = send_dpop_json(
            server,
            reqwest::Method::POST,
            "/v1/keys/rotate",
            &bob_fresh,
            Some(&dev_b2),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": format!("blob_t5_poison_{tried_gen}_{suffix}"),
                "new_key_version": 2,
                "device_id": dev_b2.device_id,
                "envelopes": [
                    build_wrapped_envelope_json(&wkek2, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                    build_wrapped_envelope_json(&wkek2, &dev_b2, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                ],
                "wkek_commitment": wkek_commitment_to_json(&poisoned_comm),
            })),
        )
        .await;
        assert_eq!(
            st, 400,
            "B-1 pre-rotation: revoked RSK_b1 (gen={tried_gen}) must be rejected: {body}"
        );
        assert_eq!(body["error"]["code"], "WKEK_COMMITMENT_INVALID");
    }

    // Owner Alice now appends `authority_seq = 3` rotating Bob's pinned `member_root_pk` to `RPK_b2`.
    let mut members_2 = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_b2.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members_2.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: auth1_hash,
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts2,
            members: members_2,
        },
        &rsk_a1,
    )
    .unwrap();
    let auth2_hash = hash_workspace_authority_statement(&auth2).unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&authority_statement_to_json(&auth2)),
    )
    .await;
    assert_eq!(st, 201, "Alice authority seq=3 failed: {body}");

    // B-1 Post-Rotation Stale `authority_seq = 2` Replay Attack:
    // Superseded `RSK_b1` references old `authority_seq = 2` where `RPK_b1` used to be pinned -> MUST fail closed!
    let stale_replay_comm = build_signed_commitment(
        &wkek2,
        &ws,
        2,
        comm1_hash,
        2,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1, &dev_b2],
        &bob.user_id,
        2,
        0,
        None,
        &rsk_b1,
        now_ts2,
    );
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        "/v1/keys/rotate",
        &bob_fresh,
        Some(&dev_b2),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": format!("blob_t5_stale_replay_{suffix}"),
            "new_key_version": 2,
            "device_id": dev_b2.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek2, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_wrapped_envelope_json(&wkek2, &dev_b2, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&stale_replay_comm),
        })),
    )
    .await;
    assert_eq!(
        st, 400,
        "B-1 post-rotation: stale authority_seq=2 replay with superseded RSK_b1 must be rejected: {body}"
    );
    assert_eq!(body["error"]["code"], "WKEK_COMMITMENT_INVALID");

    // Control: Bob signing with active gen2 `dev_b2` referencing `authority_seq = 3` SUCCEEDS cleanly!
    let valid_v2_comm = build_signed_commitment(
        &wkek2,
        &ws,
        2,
        comm1_hash,
        3,
        auth2_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1, &dev_b2],
        &bob.user_id,
        2,
        1,
        Some(&dev_b2.device_id),
        &dev_b2.dsk,
        now_ts2,
    );
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        "/v1/keys/rotate",
        &bob_fresh,
        Some(&dev_b2),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": format!("blob_t5_valid_v2_{suffix}"),
            "new_key_version": 2,
            "device_id": dev_b2.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek2, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_wrapped_envelope_json(&wkek2, &dev_b2, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&valid_v2_comm),
        })),
    )
    .await;
    assert_eq!(
        st, 200,
        "gen2 active device commitment referencing authority_seq=2 should succeed: {body}"
    );
}

#[tokio::test]
async fn t5_wkek_commitment_rejects_superseded_rsk_after_root_reset_and_authority_rotation() {
    let server = spawn_in_memory_server(false, false).await;
    let admin = bootstrap_admin(&server, "t5_b1_admin@veil.test", "Admin!T5B199").await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_t5_b1_admin", true).await;
    run_t5_b1_b2_post_reset_revoked_and_superseded_rsk_suite(&server, &admin, &admin_dev, "b1")
        .await;
}

#[tokio::test]
async fn t5_authority_append_seq2_rejects_revoked_rsk_after_admin_root_reset() {
    let server = spawn_in_memory_server(false, false).await;
    let admin = bootstrap_admin(&server, "t5_b2_admin@veil.test", "Admin!T5B299").await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_t5_b2_admin", true).await;
    run_t5_b1_b2_post_reset_revoked_and_superseded_rsk_suite(&server, &admin, &admin_dev, "b2")
        .await;
}

async fn run_t5_b1_concurrent_add_member_allowed_suite(server: &TestServer, suffix: &str) {
    let alice = register_and_enroll_user(
        server,
        &format!("t5_conc_a_{suffix}@veil.test"),
        "Alice!T5Cnc99",
    )
    .await;
    let bob = register_and_enroll_user(
        server,
        &format!("t5_conc_b_{suffix}@veil.test"),
        "Bob!T5Cnc9999",
    )
    .await;
    let dev_a1 = enroll_v3_device(server, &alice, &format!("dev_t5_cnc_a1_{suffix}"), true).await;
    let dev_b1 = enroll_v3_device(server, &bob, &format!("dev_t5_cnc_b1_{suffix}"), true).await;
    let rsk_a1 = gen_ed25519();
    let rsk_b1 = gen_ed25519();
    register_root_for_user(server, &alice, &dev_a1, &rsk_a1).await;
    register_root_for_user(server, &bob, &dev_b1, &rsk_b1).await;

    let ws = format!("ws_t5_conc_{suffix}");
    let now_ts = server.clock.now().timestamp();
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a1,
    )
    .unwrap();
    let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201, "authority seq=1 failed: {body}");

    // Concurrent `add-member` advances authority to `seq = 2` adding Bob as Editor while Alice remains Owner with unchanged `RPK_a1`.
    let mut members_2 = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_b1.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members_2.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: auth1_hash,
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts + 1,
            members: members_2,
        },
        &rsk_a1,
    )
    .unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&authority_statement_to_json(&auth2)),
    )
    .await;
    assert_eq!(st, 201, "authority seq=2 failed: {body}");

    // Commitment built against `authority_seq = 1 < latest_authority_seq = 2` MUST still succeed
    // because Alice remains Owner with unchanged `member_root_pk` and active `root_generation = 1`!
    let wkek1 = gen_wkek();
    let comm1 = build_signed_commitment(
        &wkek1,
        &ws,
        1,
        [0u8; 32],
        1,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &alice.user_id,
        1,
        1,
        Some(&dev_a1.device_id),
        &dev_a1.dsk,
        now_ts + 2,
    );
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "current_blob_id": format!("blob_t5_conc_v1_{suffix}"),
            "key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a1, &ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(
        st, 201,
        "concurrent add-member with unchanged signer must still allow commitment at authority_seq=1: {body}"
    );
}

#[tokio::test]
async fn t5_wkek_commitment_allows_concurrent_add_member_when_signer_unchanged() {
    let server = spawn_in_memory_server(false, false).await;
    run_t5_b1_concurrent_add_member_allowed_suite(&server, "mem").await;
}

async fn run_t5_b4_query_bounds_parity_suite(server: &TestServer, suffix: &str) {
    let alice = register_and_enroll_user(
        server,
        &format!("t5_b4_a_{suffix}@veil.test"),
        "Alice!T5B4999",
    )
    .await;
    let dev_a1 = enroll_v3_device(server, &alice, &format!("dev_t5_b4_a1_{suffix}"), true).await;
    let rsk_a1 = gen_ed25519();
    register_root_for_user(server, &alice, &dev_a1, &rsk_a1).await;

    let ws = format!("ws_t5_b4_{suffix}");
    let now_ts = server.clock.now().timestamp();
    let auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a1.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a1,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a1),
        Some(&authority_statement_to_json(&auth1)),
    )
    .await;
    assert_eq!(st, 201);

    // 1. GET /authority?since_authority_seq=u64::MAX -> 400 INVALID_REQUEST
    let resp = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/authority?since_authority_seq={}",
            server.base_url,
            u64::MAX
        ))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);

    // 2. GET /devices?since_roster_seq=u64::MAX -> 400 INVALID_REQUEST
    let resp = server
        .client
        .get(format!(
            "{}/v1/devices?since_roster_seq={}",
            server.base_url,
            u64::MAX
        ))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);

    // 3. GET /historical-signers/{uid}/roster?root_generation=u64::MAX -> 400 INVALID_REQUEST
    let resp = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/historical-signers/{}/roster?root_generation={}",
            server.base_url,
            alice.user_id,
            u64::MAX
        ))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);

    // 4. GET /wkek-commitment?wk_version=u32::MAX -> 400 INVALID_KEY_VERSION
    let resp = server
        .client
        .get(format!(
            "{}/v1/workspaces/{ws}/wkek-commitment?wk_version={}",
            server.base_url,
            u32::MAX
        ))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
}

#[tokio::test]
async fn t5_inmemory_query_bounds_parity_rejects_pg_overflow() {
    let server = spawn_in_memory_server(false, false).await;
    run_t5_b4_query_bounds_parity_suite(&server, "mem").await;

    // Direct store-trait parity assertions (matching Postgres u64_to_pg_i64 / u32_to_pg_i32):
    let policy = veil_server::InMemoryPolicyStore::new();
    let kv = veil_server::InMemoryKeyVaultStore::new();
    let ws = WorkspaceId::new("ws_t5_b4_direct").unwrap();
    let uid = UserId::new("usr_t5_b4_direct").unwrap();

    assert!(matches!(
        policy
            .list_workspace_authority_statements(&ws, Some(u64::MAX))
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
    assert!(matches!(
        kv.list_device_roster_statements(&uid, Some(u64::MAX), None)
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
    assert!(matches!(
        kv.list_device_roster_statements(&uid, None, Some(u64::MAX))
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_REQUEST",
            ..
        })
    ));
    assert!(matches!(
        kv.find_wkek_epoch_commitment(&ws, Some(u32::MAX)).await,
        Err(ServerError::BadRequest {
            code: "INVALID_KEY_VERSION",
            ..
        })
    ));
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn t5_pg_parity_b1_b2_b4_wkek_authority_and_bounds_hardening() {
    let db_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .expect("VEIL_TEST_DATABASE_URL must be set for live PostgreSQL 16 verification");
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&db_url)
        .await
        .expect("connect to Postgres");

    let pg_identity = PostgresIdentityStore::new(pool.clone());
    pg_identity.migrate().await.expect("run migrations");

    let cfg = Arc::new(test_config(false, false));
    let clock = Arc::new(ManualClock::new(1_771_000_000));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let pg_policy: Arc<dyn PolicyStore> = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let pg_kv: Arc<dyn KeyVaultStore> = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
    let state = AppState::with_all_stores_and_dpop(
        cfg,
        Arc::new(pg_identity),
        Arc::clone(&pg_policy),
        Arc::clone(&pg_kv),
        Arc::new(PostgresAuditStore::new(pool.clone())),
        Arc::new(PostgresExchangeSessionStore::new(pool.clone())),
        Arc::new(PostgresDpopNonceStore::new(pool.clone())),
        clock_dyn,
    )
    .expect("build PG AppState");
    let server = spawn_router(state, clock).await;

    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let admin_username = format!("pg_t5_adm_{suffix}@veil.test");
    let admin_pw = "Admin!PgT599";
    let reg_resp = server
        .client
        .post(format!("{}/v1/auth/register", server.base_url))
        .json(&json!({ "username": admin_username, "password": admin_pw }))
        .send()
        .await
        .expect("register pg t5 admin");
    assert_eq!(reg_resp.status().as_u16(), 201);
    sqlx::query("UPDATE accounts SET role = 'admin' WHERE username = $1")
        .bind(&admin_username)
        .execute(&pool)
        .await
        .expect("promote pg t5 admin");
    let admin = login_and_enroll_totp(&server, &admin_username, admin_pw).await;
    let admin_dev =
        enroll_v3_device(&server, &admin, &format!("dev_pg_t5_adm_{suffix}"), true).await;

    run_t5_b1_fabricated_signer_root_generation_suite(&server, suffix).await;
    run_t5_b1_b2_post_reset_revoked_and_superseded_rsk_suite(&server, &admin, &admin_dev, suffix)
        .await;
    run_t5_b1_concurrent_add_member_allowed_suite(&server, suffix).await;
    run_t5_b4_query_bounds_parity_suite(&server, suffix).await;
    run_r1_security_regression_suite(&server, &admin, &admin_dev, &pg_policy, &pg_kv, suffix).await;
}

async fn spawn_in_memory_server_with_stores(
    require_signed_rosters: bool,
    require_device_pop: bool,
) -> (TestServer, Arc<dyn PolicyStore>, Arc<dyn KeyVaultStore>) {
    let cfg = Arc::new(test_config(require_signed_rosters, require_device_pop));
    let clock = Arc::new(ManualClock::new(1_772_000_000));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let (identity, policy, key_vault) =
        InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
    let policy_dyn: Arc<dyn PolicyStore> = Arc::new(policy);
    let kv_dyn: Arc<dyn KeyVaultStore> = Arc::new(key_vault);
    let state = AppState::with_all_stores_and_dpop(
        cfg,
        Arc::new(identity),
        Arc::clone(&policy_dyn),
        Arc::clone(&kv_dyn),
        Arc::new(InMemoryAuditStore::new()),
        Arc::new(ExchangeSessionManager::new()),
        Arc::new(InMemoryDpopNonceStore::new()),
        clock_dyn,
    )
    .expect("build AppState");
    let server = spawn_router(state, clock).await;
    (server, policy_dyn, kv_dyn)
}

async fn run_r1_security_regression_suite(
    server: &TestServer,
    admin: &Actor,
    admin_dev: &EnrolledDevice,
    policy: &Arc<dyn PolicyStore>,
    kv: &Arc<dyn KeyVaultStore>,
    suffix: &str,
) {
    let alice = register_and_enroll_user(
        server,
        &format!("r1_a_{suffix}@veil.test"),
        "Alice!R1Pass184",
    )
    .await;
    let bob =
        register_and_enroll_user(server, &format!("r1_b_{suffix}@veil.test"), "Bob!R1Pass184")
            .await;
    let eve =
        register_and_enroll_user(server, &format!("r1_e_{suffix}@veil.test"), "Eve!R1Pass184")
            .await;
    let carol = register_and_enroll_user(
        server,
        &format!("r1_c_{suffix}@veil.test"),
        "Carol!R1Pass184",
    )
    .await;
    let dev_a = enroll_v3_device(server, &alice, &format!("dev_r1_a_{suffix}"), true).await;
    let dev_b = enroll_v3_device(server, &bob, &format!("dev_r1_b_{suffix}"), true).await;
    let dev_b_cls =
        enroll_v3_device(server, &carol, &format!("dev_r1_c_cls_{suffix}"), false).await;
    let dev_e = enroll_v3_device(server, &eve, &format!("dev_r1_e_{suffix}"), true).await;

    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_e = gen_ed25519();
    register_root_for_user(server, &alice, &dev_a, &rsk_a).await;
    register_root_for_user(server, &bob, &dev_b, &rsk_b).await;
    register_root_for_user(server, &eve, &dev_e, &rsk_e).await;

    let now = server.clock.now();
    let now_ts = now.timestamp();

    // [M-1] POST /authority unconditionally requires DPoP even when VEIL_REQUIRE_DEVICE_POP=false.
    let ws_h1 = format!("ws_r1_h1_{suffix}");
    let self_genesis = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_h1.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let (st_nodpop, body_nodpop) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h1}/authority"),
        &alice,
        None,
        Some(&authority_statement_to_json(&self_genesis)),
    )
    .await;
    assert_eq!(
        st_nodpop, 401,
        "M-1: POST /authority without DPoP must be 401: {body_nodpop}"
    );
    assert_eq!(body_nodpop["error"]["code"], "DPOP_PROOF_MISSING");

    // [H-1a] Brand-new self-service genesis listing a non-caller member MUST be 403 FORBIDDEN.
    let mut multi_members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Viewer,
            member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    multi_members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let bad_multi_genesis = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_h1.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts,
            members: multi_members,
        },
        &rsk_a,
    )
    .unwrap();
    let (st_multi, _) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h1}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&bad_multi_genesis)),
    )
    .await;
    assert_eq!(
        st_multi, 403,
        "H-1a: multi-member self-service genesis must be 403"
    );

    // [H-1b] Workspace with pre-existing resource-scoped role or opaque resource cannot be hijacked by outsider Eve!
    let ws_hijack = format!("ws_r1_hijack_{suffix}");
    kv.create_opaque_resource(make_store_resource(
        &ws_hijack,
        "res_preexisting_doc",
        &format!("blob_pre_{suffix}"),
        &alice.user_id,
        now,
    ))
    .await
    .unwrap();
    let eve_hijack_genesis = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_hijack.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: eve.user_id.clone(),
            issued_at: now_ts,
            members: vec![WorkspaceAuthorityMember {
                user_id: eve.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_e.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_e,
    )
    .unwrap();
    let (st_hj, _) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_hijack}/authority"),
        &eve,
        Some(&dev_e),
        Some(&authority_statement_to_json(&eve_hijack_genesis)),
    )
    .await;
    assert_eq!(
        st_hj, 403,
        "H-1b: outsider must not hijack workspace with existing opaque_resources"
    );

    // Valid self-only genesis succeeds (201).
    let ah1 = hash_workspace_authority_statement(&self_genesis).unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h1}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&self_genesis)),
    )
    .await;
    assert_eq!(st, 201, "self-only genesis failed: {body}");

    // [H-1c] Adding nonexistent user vs existing user with wrong RPK returns UNIFORM 400 WORKSPACE_AUTHORITY_INVALID (zero 404 oracle!).
    let wrong_rpk = gen_ed25519().verifying_key().unwrap().as_bytes().to_vec();
    for (label, target_uid, target_rpk) in [
        (
            "nonexistent_user",
            "usr_does_not_exist_r1".to_owned(),
            wrong_rpk.clone(),
        ),
        ("wrong_rpk_bob", bob.user_id.clone(), wrong_rpk),
    ] {
        let mut m = vec![
            WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            },
            WorkspaceAuthorityMember {
                user_id: target_uid,
                role: WorkspaceAuthorityRole::Editor,
                member_root_pk: target_rpk,
            },
        ];
        m.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
        let bad_add = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_h1.clone(),
                authority_seq: 2,
                genesis_wk_version: 1,
                prev_hash: ah1,
                signer_user_id: alice.user_id.clone(),
                issued_at: now_ts + 1,
                members: m,
            },
            &rsk_a,
        )
        .unwrap();
        let (st_add, b_add) = send_dpop_json(
            server,
            reqwest::Method::POST,
            &format!("/v1/workspaces/{ws_h1}/authority"),
            &alice,
            Some(&dev_a),
            Some(&authority_statement_to_json(&bad_add)),
        )
        .await;
        assert_eq!(
            st_add, 400,
            "H-1c ({label}): must return uniform 400, got: {b_add}"
        );
        assert_eq!(b_add["error"]["code"], "WORKSPACE_AUTHORITY_INVALID");
    }

    // [H-3] Per-workspace one-way WKEK commitment ratchet under VEIL_REQUIRE_SIGNED_ROSTERS=false!
    let wkek1 = gen_wkek();
    let (st_h3, b_h3) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h1}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": format!("blob_h3_{suffix}"),
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, &ws_h1, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(
        st_h3, 409,
        "H-3: uncommitted manifest create after genesis authority must be 409: {b_h3}"
    );
    assert_eq!(b_h3["error"]["code"], "WKEK_COMMITMENT_REQUIRED");

    // [H-2] Add Bob at seq=2, grant Bob a resource-scoped Editor role + ABAC Deny on KeyRevoke -> removal blocked (403);
    // once Deny rule is removed, removing Bob at seq=3 cascade-revokes Bob's resource-scoped role!
    let mut members_ab = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    members_ab.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_h1.clone(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: ah1,
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts + 2,
            members: members_ab,
        },
        &rsk_a,
    )
    .unwrap();
    let ah2 = hash_workspace_authority_statement(&auth2).unwrap();
    let (st, body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h1}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth2)),
    )
    .await;
    assert_eq!(st, 201, "authority seq=2 adding Bob failed: {body}");

    let doc_id = format!("res_r1_doc_{suffix}");
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: WorkspaceId::new(&ws_h1).unwrap(),
            resource_id: Some(ResourceId::new(&doc_id).unwrap()),
            user_id: UserId::new(&bob.user_id).unwrap(),
            role: WorkspaceRole::Editor,
            granted_by: UserId::new(&alice.user_id).unwrap(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    // Add ABAC Deny rule blocking KeyRevoke on ws_h1.
    let (st_rule, rule_body) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/policies/{ws_h1}/rules"),
        admin,
        Some(admin_dev),
        Some(&json!({
            "effect": "deny",
            "priority": 10,
            "enabled": true,
            "condition": {
                "type": "action_in",
                "actions": ["key_revoke"]
            }
        })),
    )
    .await;
    assert_eq!(
        st_rule, 201,
        "create ABAC KeyRevoke Deny rule failed: {rule_body}"
    );
    let rule_id = rule_body["rule_id"].as_str().unwrap().to_owned();

    let auth3_remove_bob = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_h1.clone(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: ah2,
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts + 3,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let (st_deny, _) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h1}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth3_remove_bob)),
    )
    .await;
    assert_eq!(
        st_deny, 403,
        "H-2: ABAC KeyRevoke Deny must block member removal via POST /authority"
    );

    // Delete Deny rule -> removal succeeds AND Bob's resource-scoped role on doc_id is cascade-revoked!
    let (st_del, _) = send_dpop_json(
        server,
        reqwest::Method::DELETE,
        &format!("/v1/policies/{ws_h1}/rules/{rule_id}"),
        admin,
        Some(admin_dev),
        None,
    )
    .await;
    assert_eq!(st_del, 200);

    let (st_rem, body_rem) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h1}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth3_remove_bob)),
    )
    .await;
    assert_eq!(
        st_rem, 201,
        "H-2 removal after deleting Deny rule failed: {body_rem}"
    );

    let active_roles = policy
        .list_role_assignments(&WorkspaceId::new(&ws_h1).unwrap(), false)
        .await
        .unwrap();
    assert!(
        !active_roles
            .iter()
            .any(|r| r.user_id.as_str() == bob.user_id && r.revoked_at.is_none()),
        "H-2: removed member must retain ZERO active workspace or resource-scoped roles: {active_roles:?}"
    );

    // [H-4 & M-1 & M-3] Standalone POST /wkek-commitment hardening:
    // 1. Missing DPoP -> 401 DPOP_PROOF_MISSING even with VEIL_REQUIRE_DEVICE_POP=false
    // 2. Stale manifest -> 409 WKEK_EPOCH_STALE
    // 3. HNDL-tainted epoch (even a REVOKED classical envelope at current_wk_ver) -> 400 PQ_HYBRID_KEM_REQUIRED for StrictPqHybrid
    let ws_h4 = format!("ws_r1_h4_{suffix}");
    let h4_auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_h4.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts + 4,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let h4_ah1 = hash_workspace_authority_statement(&h4_auth1).unwrap();
    let (st, _) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h4}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&h4_auth1)),
    )
    .await;
    assert_eq!(st, 201);

    // Seed pre-H-3 uncommitted manifest + active PQ envelope for dev_a + REVOKED classical envelope for dev_b_cls!
    let wkek_h4 = gen_wkek();
    let aad_h4 = format!("{ws_h4}:{WORKSPACE_MANIFEST_RESOURCE_ID}:v1");
    kv.create_opaque_resource(make_store_resource(
        &ws_h4,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        &format!("blob_h4_{suffix}"),
        &alice.user_id,
        now,
    ))
    .await
    .unwrap();
    let kp_a = match &dev_a.kem {
        DeviceKem::Hybrid(kp) => Some(kp),
        DeviceKem::Classical(_) => None,
    }
    .expect("expected hybrid dev_a");
    let w_a = wrap_key_hybrid_with_options(
        &wkek_h4,
        kp_a.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 1,
            aad: aad_h4.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (ct_a, tag_a) = w_a
        .wrapped_key_ciphertext
        .split_at(w_a.wrapped_key_ciphertext.len() - 16);
    kv.store_wrapped_envelope(WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: WorkspaceId::new(&ws_h4).unwrap(),
        resource_id: ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        key_version: 1,
        recipient_user_id: UserId::new(&alice.user_id).unwrap(),
        recipient_device_id: DeviceId::new(&dev_a.device_id).unwrap(),
        wrap_algorithm: w_a.algorithm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: w_a.ephemeral_public_key.try_into().unwrap(),
        kem_ciphertext: w_a.kem_ciphertext,
        nonce: w_a.nonce.try_into().unwrap(),
        wrapped_key_ciphertext: ct_a.to_vec(),
        integrity_tag: tag_a.try_into().unwrap(),
        aad_context: aad_h4.as_bytes().to_vec(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    })
    .await
    .unwrap();
    // Grant Carol an active workspace role on ws_h4 so the revoked classical envelope passes membership checks.
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: WorkspaceId::new(&ws_h4).unwrap(),
            resource_id: None,
            user_id: UserId::new(&carol.user_id).unwrap(),
            role: WorkspaceRole::Editor,
            granted_by: UserId::new(&alice.user_id).unwrap(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    // Insert a REVOKED classical envelope at version 1 (HNDL-tainted epoch!).
    let w_cls = wrap_key_with_options(
        &wkek_h4,
        &X25519PublicKey::from_bytes(dev_b_cls.x25519_pk_bytes()),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::Workspace,
            key_version: 1,
            aad: aad_h4.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (ct_c, tag_c) = w_cls
        .wrapped_key_ciphertext
        .split_at(w_cls.wrapped_key_ciphertext.len() - 16);
    let eph_c: [u8; 32] = w_cls.ephemeral_public_key.clone().try_into().unwrap();
    let nonce_c: [u8; 12] = w_cls.nonce.clone().try_into().unwrap();
    let integrity_tag_c: [u8; 16] = tag_c.try_into().unwrap();
    kv.store_wrapped_envelope(WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: WorkspaceId::new(&ws_h4).unwrap(),
        resource_id: ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        key_version: 1,
        recipient_user_id: UserId::new(&carol.user_id).unwrap(),
        recipient_device_id: DeviceId::new(&dev_b_cls.device_id).unwrap(),
        wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: eph_c,
        kem_ciphertext: None,
        nonce: nonce_c,
        wrapped_key_ciphertext: ct_c.to_vec(),
        integrity_tag: integrity_tag_c,
        aad_context: aad_h4.as_bytes().to_vec(),
        status: WrappedEnvelopeStatus::Revoked,
        created_at: now,
        revoked_at: Some(now),
    })
    .await
    .unwrap();

    let h4_strict_comm = build_signed_commitment(
        &wkek_h4,
        &ws_h4,
        1,
        [0u8; 32],
        1,
        h4_ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        now_ts + 5,
    );

    // [M-1] POST /wkek-commitment without DPoP -> 401 DPOP_PROOF_MISSING.
    let (st_c_nodpop, b_c_nodpop) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h4}/wkek-commitment"),
        &alice,
        None,
        Some(&wkek_commitment_to_json(&h4_strict_comm)),
    )
    .await;
    assert_eq!(
        st_c_nodpop, 401,
        "M-1: POST /wkek-commitment without DPoP must be 401: {b_c_nodpop}"
    );
    assert_eq!(b_c_nodpop["error"]["code"], "DPOP_PROOF_MISSING");

    // [H-4a] HNDL-tainted epoch (revoked classical envelope present at v1) -> 400 PQ_HYBRID_KEM_REQUIRED!
    let (st_hndl, b_hndl) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_h4}/wkek-commitment"),
        &alice,
        Some(&dev_a),
        Some(&wkek_commitment_to_json(&h4_strict_comm)),
    )
    .await;
    assert_eq!(
        st_hndl, 400,
        "H-4: StrictPqHybrid commitment on HNDL-tainted epoch must be 400: {b_hndl}"
    );
    assert_eq!(b_hndl["error"]["code"], "PQ_HYBRID_KEM_REQUIRED");

    // [H-4b] Stale manifest -> 409 WKEK_EPOCH_STALE!
    let ws_stale = format!("ws_r1_stale_{suffix}");
    let st_auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_stale.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts + 6,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let st_ah1 = hash_workspace_authority_statement(&st_auth1).unwrap();
    let (st, _) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_stale}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&st_auth1)),
    )
    .await;
    assert_eq!(st, 201);
    let mut stale_rec = make_store_resource(
        &ws_stale,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        &format!("blob_stale_{suffix}"),
        &alice.user_id,
        now,
    );
    stale_rec.wkek_epoch_status = WkekEpochStatus::Stale;
    stale_rec.wkek_stale_reason =
        Some(veil_server::keys::WKEK_STALE_REASON_DEVICE_REVOKED.to_owned());
    stale_rec.wkek_stale_since = Some(now);
    kv.create_opaque_resource(stale_rec).await.unwrap();
    let stale_comm = build_signed_commitment(
        &wkek_h4,
        &ws_stale,
        1,
        [0u8; 32],
        1,
        st_ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        now_ts + 7,
    );
    let (st_stale, b_stale) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_stale}/wkek-commitment"),
        &alice,
        Some(&dev_a),
        Some(&wkek_commitment_to_json(&stale_comm)),
    )
    .await;
    assert_eq!(
        st_stale, 409,
        "H-4: stale manifest commitment must be 409: {b_stale}"
    );
    assert_eq!(b_stale["error"]["code"], "WKEK_EPOCH_STALE");

    // [M-3] Single-envelope `store_wrapped_envelope` enforces strict_pq_hybrid on a committed manifest!
    let ws_m3 = format!("ws_r1_m3_{suffix}");
    let m3_auth1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws_m3.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: now_ts + 8,
            members: vec![WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let m3_ah1 = hash_workspace_authority_statement(&m3_auth1).unwrap();
    let (st, _) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_m3}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&m3_auth1)),
    )
    .await;
    assert_eq!(st, 201);
    let m3_comm = build_signed_commitment(
        &wkek_h4,
        &ws_m3,
        1,
        [0u8; 32],
        1,
        m3_ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        now_ts + 9,
    );
    let (st, _) = send_dpop_json(
        server,
        reqwest::Method::POST,
        &format!("/v1/workspaces/{ws_m3}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": format!("blob_m3_{suffix}"),
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek_h4, &dev_a, &ws_m3, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&m3_comm),
        })),
    )
    .await;
    assert_eq!(st, 201);
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: WorkspaceId::new(&ws_m3).unwrap(),
            resource_id: None,
            user_id: UserId::new(&carol.user_id).unwrap(),
            role: WorkspaceRole::Editor,
            granted_by: UserId::new(&alice.user_id).unwrap(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let m3_res = kv
        .store_wrapped_envelope(WrappedKeyEnvelopeRecord {
            envelope_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(&ws_m3).unwrap(),
            resource_id: ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
            key_version: 1,
            recipient_user_id: UserId::new(&carol.user_id).unwrap(),
            recipient_device_id: DeviceId::new(&dev_b_cls.device_id).unwrap(),
            wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            ephemeral_public_key: eph_c,
            kem_ciphertext: None,
            nonce: nonce_c,
            wrapped_key_ciphertext: ct_c.to_vec(),
            integrity_tag: integrity_tag_c,
            aad_context: aad_h4.as_bytes().to_vec(),
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        })
        .await;
    assert!(
        matches!(
            m3_res,
            Err(ServerError::BadRequest {
                code: "PQ_HYBRID_KEM_REQUIRED",
                ..
            })
        ),
        "M-3: store_wrapped_envelope must reject classical wrap on strict_pq_hybrid manifest, got: {m3_res:?}"
    );
}

#[tokio::test]
async fn r1_inmemory_security_regression_h1_h2_h3_h4_m1_m3() {
    let (server, policy, kv) = spawn_in_memory_server_with_stores(false, false).await;
    let admin = bootstrap_admin(&server, "r1_adm_mem@veil.test", "Admin!R1Pass184").await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_r1_adm_mem", true).await;
    run_r1_security_regression_suite(&server, &admin, &admin_dev, &policy, &kv, "mem").await;
}
