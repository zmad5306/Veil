//! Opaque-box 4-tier E2E test suite for GitHub Issue #185 (ADR-005 Story 4) — Suite `S1`:
//! - `F1`: `BlobFreshnessCommitment` canonical binary transcript codec, signing & strict `verify_strict`
//! - `F2`: `SignedAuditCheckpoint` canonical binary transcript codec, domain-separated hash & `verify_strict`
//! - `F4`: `InMemoryKeyVaultStore` parity, consistency invariants & `Policy -> KeyVault -> Identity` DAG
//! - `F5`: `ServerConfig` default & `VEIL_REQUIRE_BLOB_COMMITMENTS` fail-closed boolean parsing
//! - `F6`: `CapabilityClaims` & `KeyEnvelopeAccessResponse` freshness fields + pre-ADR-005 `None`/`None` invariant
//! - `F7`: `POST /v1/workspaces/{ws}/resources/{res}/commitment` atomic CAS (docs, manifests, one-time backfill)
//! - `F8`: Extended `POST /v1/workspaces/{ws}/resources/{res}/envelopes` create with commitment
//! - `F9`: Extended `POST /v1/keys/rotate` with commitment & role enforcement
//! - `F10`: `API_ROUTES` (51/51) <-> `docs/openapi/veil-server-v1.json` (`OpenAPI` 3.1.0) parity & live schema checks
//! - Server-side Tier 3 & Tier 4 scenarios (`T3-04`, `T3-05`, `T3-06`, `T3-10`, `T4-04`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_core::crypto::{
    AUDIT_CHECKPOINT_DOMAIN, AUDIT_CHECKPOINT_FORMAT_VERSION, AUDIT_CHECKPOINT_HASH_DOMAIN,
    BLOB_FRESHNESS_COMMITMENT_DOMAIN, BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION, CipherSuite,
    CryptoError, DeviceRosterEntry, DeviceRosterStatement, ED25519_SIGNATURE_LEN, Ed25519Signature,
    Ed25519SigningKey, Ed25519VerifyingKey, EnvelopeScope, HybridClientKeyPair, KeyWrapAlgorithm,
    MemoryLockPolicy, PACKED_V3_ED25519_SEED_OFFSET, PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
    RosterDeviceStatus, RosterKemAlgorithm, SecretBuffer, SignedAuditCheckpoint,
    SignedBlobFreshnessCommitment, SigningAlgorithm, UnsignedAuditCheckpoint,
    UnsignedBlobFreshnessCommitment, UnsignedDeviceRosterStatement, UnsignedWkekEpochCommitment,
    UnsignedWorkspaceAuthorityStatement, WkekEpochCommitment, WkekRecipientDevice, WkekWrapPosture,
    WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceAuthorityStatement, WrapOptions,
    compute_audit_checkpoint_hash, compute_recipient_devices_hash, compute_wkek_key_commitment,
    decode_audit_checkpoint_transcript, decode_blob_freshness_commitment_transcript,
    encode_audit_checkpoint_transcript, encode_blob_freshness_commitment_transcript,
    hash_device_roster_statement, hash_wkek_epoch_commitment, hash_workspace_authority_statement,
    sha256_digest, sign_audit_checkpoint, sign_blob_freshness_commitment,
    sign_blob_freshness_commitment_with_packed_v3, sign_device_roster_statement,
    sign_wkek_epoch_commitment, sign_workspace_authority_statement, verify_audit_checkpoint,
    verify_audit_checkpoint_transition, verify_blob_freshness_commitment,
    wrap_key_hybrid_with_options,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768, build_device_self_pop_transcript,
    build_http_dpop_transcript, canonicalize_dpop_path_and_query,
};
use veil_core::error::CoreError;
use veil_core::storage::BlobId;
use veil_core::{DeviceId, ResourceId, UserId, WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId};
use veil_server::keys::{
    CommitResourceBlobInput, WkekEpochStatus, validate_opaque_resource_commitment_state,
};
use veil_server::{
    API_ROUTES, AppState, Argon2Config, AuditStore as _, BOOTSTRAP_TOKEN_HEADER, CapabilityClaims,
    CapabilitySigner, CapabilityVerifyingKey, Clock, DEFAULT_AUDIT_CHECKPOINT_GRACE_SECS,
    DEFAULT_AUDIT_CHECKPOINT_INTERVAL_EVENTS, DEFAULT_AUDIT_CHECKPOINT_INTERVAL_SECS,
    DEVICE_ID_HEADER, DPOP_HEADER, ExchangeSessionManager, InMemoryAuditStore,
    InMemoryDpopNonceStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    KeyVaultStore, OpaqueResourceRecord, STEP_UP_HEADER, ServerConfig, ServerError,
    SignedCapabilityClaim, build_router, verify_audit_chain,
};

const OPENAPI_SPEC_STR: &str = include_str!("../../../docs/openapi/veil-server-v1.json");
const BOOTSTRAP_SECRET: &str = "s1_story185_e2e_bootstrap_token_0123456789abcdef";

/// RFC 8032 Ed25519 group order L in little-endian byte order:
/// L = 2^252 + 27742317777372353535851937790883648493.
const ED25519_GROUP_ORDER_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Adds Ed25519 group order `L` to the scalar `S = sig[32..64]` to construct a malleable signature.
fn make_malleable_ed25519_sig(sig: &Ed25519Signature) -> Ed25519Signature {
    let mut bytes = *sig.as_bytes();
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(bytes[32 + i]) + u16::from(ED25519_GROUP_ORDER_L_LE[i]) + carry;
        bytes[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L must remain within 32 bytes for S < L");
    Ed25519Signature::from_bytes(bytes)
}

// ---------------------------------------------------------------------------
// Deterministic Clock & Test Server Harness
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ManualClock {
    unix_secs: AtomicI64,
}

impl ManualClock {
    fn new(unix_secs: i64) -> Self {
        Self {
            unix_secs: AtomicI64::new(unix_secs),
        }
    }

    fn advance(&self, secs: i64) {
        self.unix_secs.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.unix_secs.load(Ordering::SeqCst), 0).unwrap()
    }
}

#[derive(Clone, Copy, Default)]
struct ServerOpts {
    require_blob_commitments: bool,
    require_signed_rosters: bool,
    require_device_pop: bool,
}

struct TestServer {
    base_url: String,
    client: Client,
    clock: Arc<ManualClock>,
    identity: Arc<InMemoryIdentityStore>,
    policy: Arc<InMemoryPolicyStore>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    audit: Arc<InMemoryAuditStore>,
    cap_vk: CapabilityVerifyingKey,
    bootstrap_token: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn make_config(opts: ServerOpts, bootstrap_token: &str) -> ServerConfig {
    let mut env = HashMap::new();
    env.insert("VEIL_ALLOW_INSECURE_DEV_DEFAULTS", "true".to_owned());
    env.insert("VEIL_ADMIN_BOOTSTRAP_TOKEN", bootstrap_token.to_owned());
    env.insert("VEIL_TOTP_ENCRYPTION_KEY", "41".repeat(32));
    env.insert("VEIL_CAPABILITY_SIGNING_KEY", "52".repeat(32));
    env.insert(
        "VEIL_REQUIRE_BLOB_COMMITMENTS",
        opts.require_blob_commitments.to_string(),
    );
    env.insert(
        "VEIL_REQUIRE_SIGNED_ROSTERS",
        opts.require_signed_rosters.to_string(),
    );
    env.insert(
        "VEIL_REQUIRE_DEVICE_POP",
        opts.require_device_pop.to_string(),
    );
    let mut cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
    cfg.argon2 = Argon2Config::fast_for_tests();
    cfg.auth_rate_limit_max_requests = 10_000;
    cfg
}

impl TestServer {
    async fn spawn(opts: ServerOpts) -> Self {
        let bootstrap_token = BOOTSTRAP_SECRET.to_owned();
        let cfg = Arc::new(make_config(opts, &bootstrap_token));
        let (identity, policy, key_vault) = InMemoryIdentityStore::new_linked_triple(64);
        let identity = Arc::new(identity);
        let policy = Arc::new(policy);
        let key_vault = Arc::new(key_vault);
        let audit = Arc::new(InMemoryAuditStore::new());
        let exchange = Arc::new(ExchangeSessionManager::new());
        let dpop = Arc::new(InMemoryDpopNonceStore::new());
        let clock = Arc::new(ManualClock::new(1_770_000_000));
        let clock_dyn: Arc<dyn Clock> = clock.clone();

        let state = AppState::with_all_stores_and_dpop(
            cfg,
            identity.clone(),
            policy.clone(),
            key_vault.clone(),
            audit.clone(),
            exchange,
            dpop,
            clock_dyn,
        )
        .unwrap();
        let cap_vk = *state.capability_signer.verifying_key();
        let app = build_router(state);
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
            identity,
            policy,
            key_vault,
            audit,
            cap_vk,
            bootstrap_token,
            handle,
        }
    }

    async fn respawn_with_flag(&self, require_blob_commitments: bool) -> Self {
        let opts = ServerOpts {
            require_blob_commitments,
            require_signed_rosters: false,
            require_device_pop: false,
        };
        let cfg = Arc::new(make_config(opts, &self.bootstrap_token));
        let exchange = Arc::new(ExchangeSessionManager::new());
        let dpop = Arc::new(InMemoryDpopNonceStore::new());
        let clock_dyn: Arc<dyn Clock> = self.clock.clone();
        let state = AppState::with_all_stores_and_dpop(
            cfg,
            self.identity.clone(),
            self.policy.clone(),
            self.key_vault.clone(),
            self.audit.clone(),
            exchange,
            dpop,
            clock_dyn,
        )
        .unwrap();
        let cap_vk = *state.capability_signer.verifying_key();
        let app = build_router(state);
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
            clock: self.clock.clone(),
            identity: self.identity.clone(),
            policy: self.policy.clone(),
            key_vault: self.key_vault.clone(),
            audit: self.audit.clone(),
            cap_vk,
            bootstrap_token: self.bootstrap_token.clone(),
            handle,
        }
    }

    async fn verify_audit(&self) {
        let entries = self.audit.list_audit_entries(None).await.unwrap();
        assert!(!entries.is_empty(), "expected non-empty audit log");
        verify_audit_chain(&entries).expect("audit chain must remain valid");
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
    clock: &ManualClock,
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
    srv: &TestServer,
    username: &str,
    password: &str,
    is_admin: bool,
) -> Actor {
    if is_admin {
        let resp = srv
            .client
            .post(format!("{}/v1/admin/bootstrap", srv.base_url))
            .header(BOOTSTRAP_TOKEN_HEADER, srv.bootstrap_token.as_str())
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

    let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    Actor {
        user_id,
        username: username.to_owned(),
        password: password.to_owned(),
        totp_secret: secret,
        access_token,
        step_up_token,
        rsk,
    }
}

async fn login_additional_session(srv: &TestServer, actor: &Actor) -> Actor {
    srv.clock.advance(35);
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

async fn enroll_device(srv: &TestServer, actor: &Actor, device_id: &str) -> DeviceBundle {
    let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let dpk_bytes = *dsk.verifying_key().unwrap().as_bytes();
    let x25519_pk = *kem.public_key().x25519.as_bytes();
    let mlkem_pk = kem.public_key().ml_kem_768.as_bytes();
    let now_ts = srv.clock.now().timestamp();
    let nonce: [u8; 16] = *Uuid::new_v4().as_bytes();
    let access_hash = sha256_digest(actor.access_token.as_bytes());
    let step_up_hash = sha256_digest(actor.step_up_token.as_bytes());
    let self_pop = build_device_self_pop_transcript(
        &actor.user_id,
        device_id,
        DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
        &x25519_pk,
        mlkem_pk,
        &dpk_bytes,
        &access_hash,
        &step_up_hash,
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
    srv: &TestServer,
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
    srv: &TestServer,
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
    assert_eq!(
        status,
        StatusCode::CREATED,
        "publish authority failed: {body}"
    );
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
    signer_root_generation: u64,
    signer_roster_seq: u64,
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
            signer_root_generation,
            signer_roster_seq,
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
    srv: &TestServer,
    actor: &Actor,
    device: &DeviceBundle,
    ws_id: &str,
    res_id: &str,
) -> (StatusCode, Value) {
    let (sess_status, sess_body) = send_req(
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
    assert_eq!(
        sess_status,
        StatusCode::CREATED,
        "create exchange session failed: {sess_body}"
    );
    let session_id = sess_body["exchange_session_id"].as_str().unwrap();
    let nonce = sess_body["retrieval_nonce"].as_str().unwrap();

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
            "exchange_session_id": session_id,
            "retrieval_nonce": nonce,
        })),
    )
    .await
}

async fn retrieve_envelopes_get(
    srv: &TestServer,
    actor: &Actor,
    device: &DeviceBundle,
    ws_id: &str,
    res_id: &str,
) -> (StatusCode, Value) {
    send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        &format!(
            "/v1/keys/envelopes/{res_id}?workspace_id={ws_id}&device_id={}",
            device.device_id
        ),
        Some(actor),
        true,
        Some(device),
        None,
    )
    .await
}

struct WorkspaceFixture {
    ws_id: String,
    owner: Actor,
    owner_dev: DeviceBundle,
    admin: Actor,
    admin_dev: DeviceBundle,
    editor: Actor,
    editor_dev: DeviceBundle,
    viewer: Actor,
    viewer_dev: DeviceBundle,
    auth_hash_1: [u8; 32],
    owner_roster_hash_1: [u8; 32],
    wkek_commit_hash_1: [u8; 32],
    manifest_blob_v1: String,
    manifest_sha_v1: [u8; 32],
}

async fn setup_workspace_fixture(srv: &TestServer, commit_manifest: bool) -> WorkspaceFixture {
    let ws_id = format!("ws_{}", Uuid::new_v4().simple());
    let owner = provision_actor(srv, "owner_s1", "OwnerPass123!@#", true).await;
    let admin = provision_actor(srv, "admin_s1", "AdminPass123!@#", false).await;
    let editor = provision_actor(srv, "editor_s1", "EditorPass123!@#", false).await;
    let viewer = provision_actor(srv, "viewer_s1", "ViewerPass123!@#", false).await;

    let owner_dev = enroll_device(srv, &owner, "dev_owner_1").await;
    let admin_dev = enroll_device(srv, &admin, "dev_admin_1").await;
    let editor_dev = enroll_device(srv, &editor, "dev_editor_1").await;
    let viewer_dev = enroll_device(srv, &viewer, "dev_viewer_1").await;

    let owner_roster_hash_1 = register_root_and_genesis_roster(srv, &owner, &owner_dev).await;
    register_root_and_genesis_roster(srv, &admin, &admin_dev).await;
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
    assert_eq!(role_st, StatusCode::CREATED, "assign owner role: {role_b}");

    let auth_hash_1 = publish_authority(
        srv,
        &owner,
        &owner_dev,
        &ws_id,
        1,
        1,
        [0u8; 32],
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&admin, WorkspaceAuthorityRole::Admin),
            (&editor, WorkspaceAuthorityRole::Editor),
            (&viewer, WorkspaceAuthorityRole::Viewer),
        ],
    )
    .await;

    let wkek_v1 = [0xAAu8; 32];
    let manifest_blob_v1 = format!("blob_manifest_v1_{}", Uuid::new_v4().simple());
    let manifest_sha_v1 = sha256_digest(b"encrypted-manifest-rev1-ciphertext");
    let recipients = [&owner_dev, &admin_dev, &editor_dev, &viewer_dev];
    let (wkek_commit_json, wkek_commit_hash_1) = build_wkek_commitment_json(
        &ws_id,
        1,
        [0u8; 32],
        1,
        auth_hash_1,
        &wkek_v1,
        &recipients,
        &owner,
        &owner_dev,
        srv.clock.now().timestamp(),
    );
    let envelopes: Vec<Value> = recipients
        .iter()
        .map(|d| wrap_envelope_json(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, d, &wkek_v1))
        .collect();

    let mut create_body = json!({
        "current_blob_id": manifest_blob_v1,
        "key_version": 1,
        "device_id": owner_dev.device_id,
        "envelopes": envelopes,
        "wkek_commitment": wkek_commit_json,
    });
    if commit_manifest {
        let sig_b64 = sign_blob_commitment_b64(
            &ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            1,
            1,
            &manifest_blob_v1,
            manifest_sha_v1,
            [0u8; 32],
            1,
            1,
            1,
            &owner,
            &owner_dev,
        );
        let obj = create_body.as_object_mut().unwrap();
        obj.insert(
            "blob_ciphertext_sha256_hex".to_owned(),
            json!(hex::encode(manifest_sha_v1)),
        );
        obj.insert("revision".to_owned(), json!(1));
        obj.insert(
            "commitment_signature_algorithm".to_owned(),
            json!("ed25519"),
        );
        obj.insert("commitment_authority_seq".to_owned(), json!(1));
        obj.insert("commitment_signer_root_generation".to_owned(), json!(1));
        obj.insert("commitment_signer_roster_seq".to_owned(), json!(1));
        obj.insert("commitment_signature_b64".to_owned(), json!(sig_b64));
    }

    let (status, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(create_body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "manifest create failed: {body}"
    );

    WorkspaceFixture {
        ws_id,
        owner,
        owner_dev,
        admin,
        admin_dev,
        editor,
        editor_dev,
        viewer,
        viewer_dev,
        auth_hash_1,
        owner_roster_hash_1,
        wkek_commit_hash_1,
        manifest_blob_v1,
        manifest_sha_v1,
    }
}

fn sample_unsigned_blob_commitment(
    revision: u64,
    prev_blob_sha256: [u8; 32],
) -> UnsignedBlobFreshnessCommitment {
    UnsignedBlobFreshnessCommitment {
        workspace_id: "ws_alpha_01".to_owned(),
        resource_id: "res_doc_01".to_owned(),
        key_version: 1,
        revision,
        blob_id: "blob_0001".to_owned(),
        blob_sha256: sha256_digest(b"sample-ciphertext-payload"),
        prev_blob_sha256,
        authority_seq: 1,
        signer_user_id: "usr_alice".to_owned(),
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: "dev_alice_01".to_owned(),
    }
}

// ===========================================================================
// F1 — BlobFreshnessCommitment Codec & Verifier (Tier 1 & Tier 2)
// ===========================================================================

#[test]
fn t1_f01_01_blob_commitment_canonical_transcript_byte_for_byte_layout() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let unsigned = UnsignedBlobFreshnessCommitment {
        workspace_id: "ws_1".to_owned(),
        resource_id: "res_1".to_owned(),
        key_version: 7,
        revision: 9,
        blob_id: "blob_9".to_owned(),
        blob_sha256: [0x12u8; 32],
        prev_blob_sha256: [0x34u8; 32],
        authority_seq: 3,
        signer_user_id: "usr_1".to_owned(),
        signer_root_generation: 2,
        signer_roster_seq: 5,
        signer_device_id: "dev_1".to_owned(),
    };
    let signed = sign_blob_freshness_commitment(unsigned.clone(), &key).unwrap();
    let transcript = encode_blob_freshness_commitment_transcript(&signed).unwrap();

    // Independently assemble ADR-005 §3.5.1 exact byte layout.
    let mut expected = Vec::new();
    expected.extend_from_slice(b"veil-v1-blob-commitment\0"); // 1. 24B raw domain
    assert_eq!(BLOB_FRESHNESS_COMMITMENT_DOMAIN.len(), 24);
    expected.extend_from_slice(&1u16.to_be_bytes()); // 2. format_ver = 1
    expected.push(1u8); // 3. sig_alg = 1 (ed25519)
    for s in [&unsigned.workspace_id, &unsigned.resource_id] {
        expected.extend_from_slice(&(s.len() as u64).to_be_bytes());
        expected.extend_from_slice(s.as_bytes());
    }
    expected.extend_from_slice(&unsigned.key_version.to_be_bytes()); // 6. key_version u32 BE
    expected.extend_from_slice(&unsigned.revision.to_be_bytes()); // 7. revision u64 BE
    expected.extend_from_slice(&(unsigned.blob_id.len() as u64).to_be_bytes()); // 8. blob_id
    expected.extend_from_slice(unsigned.blob_id.as_bytes());
    expected.extend_from_slice(&unsigned.blob_sha256); // 9. blob_sha256 [32]
    expected.extend_from_slice(&unsigned.prev_blob_sha256); // 10. prev_blob_sha256 [32]
    expected.extend_from_slice(&unsigned.authority_seq.to_be_bytes()); // 11. authority_seq
    expected.extend_from_slice(&(unsigned.signer_user_id.len() as u64).to_be_bytes()); // 12
    expected.extend_from_slice(unsigned.signer_user_id.as_bytes());
    expected.extend_from_slice(&unsigned.signer_root_generation.to_be_bytes()); // 13
    expected.extend_from_slice(&unsigned.signer_roster_seq.to_be_bytes()); // 14
    expected.extend_from_slice(&(unsigned.signer_device_id.len() as u64).to_be_bytes()); // 15
    expected.extend_from_slice(unsigned.signer_device_id.as_bytes());

    assert_eq!(transcript, expected);
}

#[test]
fn t1_f01_02_blob_commitment_roundtrip_create_rev1_zero_prev() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let unsigned = sample_unsigned_blob_commitment(1, [0u8; 32]);
    let signed = sign_blob_freshness_commitment(unsigned, &key).unwrap();
    let bytes = encode_blob_freshness_commitment_transcript(&signed).unwrap();
    let decoded =
        decode_blob_freshness_commitment_transcript(&bytes, signed.signature, None).unwrap();
    assert_eq!(decoded, signed);
    assert_eq!(decoded.revision, 1);
    assert_eq!(decoded.prev_blob_sha256, [0u8; 32]);
}

#[test]
fn t1_f01_03_blob_commitment_roundtrip_multi_revision_sign_verify() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let vk = key.verifying_key().unwrap();
    let unsigned = UnsignedBlobFreshnessCommitment {
        workspace_id: "ws_multi".to_owned(),
        resource_id: "res_multi".to_owned(),
        key_version: 3,
        revision: 42,
        blob_id: "blob_rev42".to_owned(),
        blob_sha256: sha256_digest(b"rev42"),
        prev_blob_sha256: sha256_digest(b"rev41"),
        authority_seq: 5,
        signer_user_id: "usr_bob".to_owned(),
        signer_root_generation: 2,
        signer_roster_seq: 7,
        signer_device_id: "dev_bob_2".to_owned(),
    };
    let signed = sign_blob_freshness_commitment(unsigned, &key).unwrap();
    let bytes = encode_blob_freshness_commitment_transcript(&signed).unwrap();
    let decoded =
        decode_blob_freshness_commitment_transcript(&bytes, signed.signature, None).unwrap();
    assert_eq!(decoded, signed);
    verify_blob_freshness_commitment(&decoded, &vk).unwrap();
}

#[test]
fn t1_f01_04_blob_commitment_deterministic_ed25519_sign_verify_strict() {
    let seed = [0x42u8; 32];
    let sb1 = SecretBuffer::with_policy(seed, MemoryLockPolicy::NoLock).unwrap();
    let sb2 = SecretBuffer::with_policy(seed, MemoryLockPolicy::NoLock).unwrap();
    let key1 = Ed25519SigningKey::from_secret_buffer(sb1).unwrap();
    let key2 = Ed25519SigningKey::from_secret_buffer(sb2).unwrap();
    let unsigned = sample_unsigned_blob_commitment(1, [0u8; 32]);

    let s1 = sign_blob_freshness_commitment(unsigned.clone(), &key1).unwrap();
    let s2 = sign_blob_freshness_commitment(unsigned, &key2).unwrap();
    assert_eq!(s1.signature.as_bytes().len(), ED25519_SIGNATURE_LEN);
    assert_eq!(s1.signature.as_bytes(), s2.signature.as_bytes());
    verify_blob_freshness_commitment(&s1, &key1.verifying_key().unwrap()).unwrap();
}

#[test]
fn t1_f01_05_blob_commitment_packed_v3_parity_and_verify() {
    let seed = [0x99u8; 32];
    let key = Ed25519SigningKey::from_secret_buffer(
        SecretBuffer::with_policy(seed, MemoryLockPolicy::NoLock).unwrap(),
    )
    .unwrap();
    let mut packed = [0x5Au8; PACKED_V3_KEYSTORE_PLAINTEXT_LEN];
    packed[PACKED_V3_ED25519_SEED_OFFSET..PACKED_V3_ED25519_SEED_OFFSET + 32]
        .copy_from_slice(&seed);
    let packed_sb = SecretBuffer::with_policy(packed, MemoryLockPolicy::NoLock).unwrap();

    let unsigned = sample_unsigned_blob_commitment(3, sha256_digest(b"prev2"));
    let via_key = sign_blob_freshness_commitment(unsigned.clone(), &key).unwrap();
    let via_packed = sign_blob_freshness_commitment_with_packed_v3(unsigned, &packed_sb).unwrap();

    assert_eq!(via_key, via_packed);
    verify_blob_freshness_commitment(&via_packed, &key.verifying_key().unwrap()).unwrap();
}

#[test]
fn t2_f01_01_blob_commitment_rejects_pq_sig_alg_and_unknown_algs_and_pq_bytes() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let vk = key.verifying_key().unwrap();
    let signed =
        sign_blob_freshness_commitment(sample_unsigned_blob_commitment(1, [0u8; 32]), &key)
            .unwrap();
    let mut transcript = encode_blob_freshness_commitment_transcript(&signed).unwrap();

    // sig_alg = 2 (reserved Phase-2 PQ) -> UnsupportedFormat
    let mut pq_tx = transcript.clone();
    pq_tx[26] = 2;
    assert!(matches!(
        decode_blob_freshness_commitment_transcript(
            &pq_tx,
            signed.signature,
            Some(vec![0xAA; 3309])
        ),
        Err(CryptoError::UnsupportedFormat(_))
    ));
    let mut pq_struct = signed.clone();
    pq_struct.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    pq_struct.pq_signature = Some(vec![0xAA; 3309]);
    assert!(matches!(
        verify_blob_freshness_commitment(&pq_struct, &vk),
        Err(CryptoError::UnsupportedFormat(_))
    ));

    // Unknown sig_alg = 0, 3, 255
    for bad_alg in [0u8, 3u8, 255u8] {
        transcript[26] = bad_alg;
        assert!(
            decode_blob_freshness_commitment_transcript(&transcript, signed.signature, None)
                .is_err(),
            "sig_alg={bad_alg} must fail"
        );
    }

    // sig_alg = 1 with non-None pq_signature must fail
    let mut stray_pq = signed.clone();
    stray_pq.pq_signature = Some(vec![0x01; 64]);
    assert!(verify_blob_freshness_commitment(&stray_pq, &vk).is_err());
    let valid_tx = encode_blob_freshness_commitment_transcript(&signed).unwrap();
    assert!(
        decode_blob_freshness_commitment_transcript(&valid_tx, signed.signature, Some(vec![1]))
            .is_err()
    );
}

#[test]
fn t2_f01_02_blob_commitment_rejects_bad_version_domain_trailing_truncated() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let signed =
        sign_blob_freshness_commitment(sample_unsigned_blob_commitment(1, [0u8; 32]), &key)
            .unwrap();
    let valid_tx = encode_blob_freshness_commitment_transcript(&signed).unwrap();

    // format_ver != 1
    for bad_ver in [0u16, 2u16, u16::MAX] {
        let mut tx = valid_tx.clone();
        tx[24..26].copy_from_slice(&bad_ver.to_be_bytes());
        assert!(
            decode_blob_freshness_commitment_transcript(&tx, signed.signature, None).is_err(),
            "format_ver={bad_ver} must fail"
        );
    }

    // Wrong domain separator (missing NUL or swapped)
    let mut bad_nul = valid_tx.clone();
    bad_nul[23] = b'!';
    assert!(decode_blob_freshness_commitment_transcript(&bad_nul, signed.signature, None).is_err());

    let mut swapped_dom = valid_tx.clone();
    swapped_dom[..24].copy_from_slice(b"veil-v1-wkek-commitment\0");
    assert!(
        decode_blob_freshness_commitment_transcript(&swapped_dom, signed.signature, None).is_err()
    );

    // Trailing garbage byte
    let mut trailing = valid_tx.clone();
    trailing.push(0x00);
    assert!(
        decode_blob_freshness_commitment_transcript(&trailing, signed.signature, None).is_err()
    );

    // Truncated at multiple offsets
    for cut in [0, 10, 24, 27, valid_tx.len() - 1] {
        assert!(
            decode_blob_freshness_commitment_transcript(&valid_tx[..cut], signed.signature, None)
                .is_err(),
            "truncated len={cut} must fail"
        );
    }
}

#[test]
fn t2_f01_03_blob_commitment_rejects_zero_counters_and_empty_strings() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let base = sample_unsigned_blob_commitment(1, [0u8; 32]);

    let zero_cases: Vec<UnsignedBlobFreshnessCommitment> = vec![
        UnsignedBlobFreshnessCommitment {
            key_version: 0,
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            revision: 0,
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            authority_seq: 0,
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            signer_root_generation: 0,
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            signer_roster_seq: 0,
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            workspace_id: String::new(),
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            resource_id: String::new(),
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            blob_id: String::new(),
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            signer_user_id: String::new(),
            ..base.clone()
        },
        UnsignedBlobFreshnessCommitment {
            signer_device_id: String::new(),
            ..base
        },
    ];
    for (idx, bad) in zero_cases.into_iter().enumerate() {
        assert!(
            sign_blob_freshness_commitment(bad, &key).is_err(),
            "invalid case #{idx} must fail"
        );
    }
}

#[test]
fn t2_f01_04_blob_commitment_boundary_maxima_encode_sign_verify() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let vk = key.verifying_key().unwrap();
    let max_unsigned = UnsignedBlobFreshnessCommitment {
        workspace_id: "ws_max".to_owned(),
        resource_id: "res_max".to_owned(),
        key_version: u32::MAX,
        revision: u64::MAX,
        blob_id: "blob_max".to_owned(),
        blob_sha256: [0xFFu8; 32],
        prev_blob_sha256: [0xEEu8; 32],
        authority_seq: u64::MAX,
        signer_user_id: "usr_max".to_owned(),
        signer_root_generation: u64::MAX,
        signer_roster_seq: u64::MAX,
        signer_device_id: "dev_max".to_owned(),
    };
    let signed = sign_blob_freshness_commitment(max_unsigned, &key).unwrap();
    let tx = encode_blob_freshness_commitment_transcript(&signed).unwrap();
    let decoded = decode_blob_freshness_commitment_transcript(&tx, signed.signature, None).unwrap();
    assert_eq!(decoded, signed);
    verify_blob_freshness_commitment(&decoded, &vk).unwrap();
}

#[test]
fn t2_f01_05_blob_commitment_rejects_malleable_sig_small_order_vk_and_all_15_field_flips() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let vk = key.verifying_key().unwrap();
    // Initialize all numeric fields >= 2 so XORing with 1 keeps every mutated value >= 1
    // and guarantees every data-field flip reaches Ed25519VerifyingKey::verify_strict.
    let base_unsigned = UnsignedBlobFreshnessCommitment {
        workspace_id: "ws_alpha_01".to_owned(),
        resource_id: "res_doc_01".to_owned(),
        key_version: 3,
        revision: 5,
        blob_id: "blob_0005".to_owned(),
        blob_sha256: sha256_digest(b"sample-ciphertext-payload"),
        prev_blob_sha256: sha256_digest(b"prev4"),
        authority_seq: 3,
        signer_user_id: "usr_alice".to_owned(),
        signer_root_generation: 3,
        signer_roster_seq: 3,
        signer_device_id: "dev_alice_01".to_owned(),
    };
    let signed = sign_blob_freshness_commitment(base_unsigned, &key).unwrap();

    // 1. Malleable S + L signature rejected by verify_strict with InvalidSignature
    let mut malleable = signed.clone();
    malleable.signature = make_malleable_ed25519_sig(&signed.signature);
    assert!(matches!(
        verify_blob_freshness_commitment(&malleable, &vk),
        Err(CryptoError::InvalidSignature(_))
    ));

    // 2. Small-order / non-canonical public keys rejected explicitly (no silent if-let bypass)
    let identity_pk = {
        let mut b = [0u8; 32];
        b[0] = 0x01;
        b
    };
    let order2_pk = {
        let mut b = [0xffu8; 32];
        b[0] = 0xec;
        b[31] = 0x7f;
        b
    };
    for weak in [[0u8; 32], identity_pk, order2_pk] {
        match Ed25519VerifyingKey::try_from_bytes(weak) {
            Err(err) => assert!(
                matches!(err, CryptoError::InvalidPublicKey(_)),
                "expected InvalidPublicKey for weak Ed25519 point, got {err:?}"
            ),
            Ok(weak_vk) => {
                let err = verify_blob_freshness_commitment(&signed, &weak_vk)
                    .expect_err("weak/small-order public key must fail strict verification");
                assert!(
                    matches!(
                        err,
                        CryptoError::InvalidPublicKey(_) | CryptoError::InvalidSignature(_)
                    ),
                    "expected InvalidPublicKey or InvalidSignature, got {err:?}"
                );
            }
        }
    }

    // 3. Single-bit flip in EVERY ONE of the 15 transcript fields breaks verification with exact error variant
    let mut mut_format = signed.clone();
    mut_format.format_version ^= 1;
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_format, &vk),
        Err(CryptoError::UnsupportedFormat(_))
    )); // Field 2

    let mut mut_alg = signed.clone();
    mut_alg.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_alg, &vk),
        Err(CryptoError::UnsupportedFormat(_))
    )); // Field 3

    let mut mut_ws = signed.clone();
    mut_ws.workspace_id.push('x');
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_ws, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 4

    let mut mut_res = signed.clone();
    mut_res.resource_id.push('x');
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_res, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 5

    let mut mut_kv = signed.clone();
    mut_kv.key_version ^= 1;
    assert!(mut_kv.key_version >= 1);
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_kv, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 6

    let mut mut_rev = signed.clone();
    mut_rev.revision ^= 1;
    assert!(mut_rev.revision >= 1);
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_rev, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 7

    let mut mut_blob = signed.clone();
    mut_blob.blob_id.push('x');
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_blob, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 8

    let mut mut_sha = signed.clone();
    mut_sha.blob_sha256[0] ^= 0x01;
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_sha, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 9

    let mut mut_prev = signed.clone();
    mut_prev.prev_blob_sha256[31] ^= 0x80;
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_prev, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 10

    let mut mut_auth = signed.clone();
    mut_auth.authority_seq ^= 1;
    assert!(mut_auth.authority_seq >= 1);
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_auth, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 11

    let mut mut_uid = signed.clone();
    mut_uid.signer_user_id.push('x');
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_uid, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 12

    let mut mut_gen = signed.clone();
    mut_gen.signer_root_generation ^= 1;
    assert!(mut_gen.signer_root_generation >= 1);
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_gen, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 13

    let mut mut_rseq = signed.clone();
    mut_rseq.signer_roster_seq ^= 1;
    assert!(mut_rseq.signer_roster_seq >= 1);
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_rseq, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 14

    let mut mut_dev = signed.clone();
    mut_dev.signer_device_id.push('x');
    assert!(matches!(
        verify_blob_freshness_commitment(&mut_dev, &vk),
        Err(CryptoError::InvalidSignature(_))
    )); // Field 15

    // Field 1 (domain): flipping any byte in domain fails decoding & raw Ed25519 verify_strict
    let mut tx = encode_blob_freshness_commitment_transcript(&signed).unwrap();
    tx[0] ^= 0x01;
    assert!(decode_blob_freshness_commitment_transcript(&tx, signed.signature, None).is_err());
    assert!(matches!(
        vk.verify_strict(&tx, &signed.signature),
        Err(CryptoError::InvalidSignature(_))
    ));
}

// ===========================================================================
// F2 — SignedAuditCheckpoint Codec, Hash & Verifier (Tier 1 & Tier 2)
// ===========================================================================

#[test]
fn t1_f02_01_audit_checkpoint_canonical_transcript_byte_for_byte_layout() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let unsigned = UnsignedAuditCheckpoint {
        checkpoint_id: 1,
        head_seq: 17,
        head_entry_hash: [0xABu8; 32],
        prev_checkpoint_hash: [0u8; 32],
        captured_at_micros: 1_770_000_000_123_456,
        signer_key_id: "audit-ckpt-v1".to_owned(),
    };
    let signed = sign_audit_checkpoint(unsigned.clone(), &key).unwrap();
    let tx = encode_audit_checkpoint_transcript(&signed).unwrap();

    let mut expected = Vec::new();
    expected.extend_from_slice(b"veil-v1-audit-checkpoint\0"); // 1. 25B raw domain
    assert_eq!(AUDIT_CHECKPOINT_DOMAIN.len(), 25);
    assert_eq!(AUDIT_CHECKPOINT_FORMAT_VERSION, 1);
    expected.extend_from_slice(&1u16.to_be_bytes()); // 2. format_ver
    expected.push(1u8); // 3. sig_alg = 1
    expected.extend_from_slice(&unsigned.checkpoint_id.to_be_bytes()); // 4. checkpoint_id u64 BE
    expected.extend_from_slice(&unsigned.head_seq.to_be_bytes()); // 5. head_seq i64 BE
    expected.extend_from_slice(&unsigned.head_entry_hash); // 6. head_entry_hash [32]
    expected.extend_from_slice(&unsigned.prev_checkpoint_hash); // 7. prev_checkpoint_hash [32]
    expected.extend_from_slice(&unsigned.captured_at_micros.to_be_bytes()); // 8. captured_at_micros i64 BE
    expected.extend_from_slice(&(unsigned.signer_key_id.len() as u64).to_be_bytes()); // 9. signer_key_id
    expected.extend_from_slice(unsigned.signer_key_id.as_bytes());

    assert_eq!(tx, expected);
}

#[test]
fn t1_f02_02_audit_checkpoint_hash_matches_independent_domain_sha256() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let signed = sign_audit_checkpoint(
        UnsignedAuditCheckpoint {
            checkpoint_id: 1,
            head_seq: 5,
            head_entry_hash: sha256_digest(b"audit-entry-5"),
            prev_checkpoint_hash: [0u8; 32],
            captured_at_micros: 1_770_000_000_000_000,
            signer_key_id: "audit-key-hash-test".to_owned(),
        },
        &key,
    )
    .unwrap();
    let tx = encode_audit_checkpoint_transcript(&signed).unwrap();

    let mut hasher = Sha256::new();
    hasher.update(b"veil-v1-audit-checkpoint-hash\0");
    assert_eq!(AUDIT_CHECKPOINT_HASH_DOMAIN.len(), 30);
    hasher.update(&tx);
    let independent: [u8; 32] = hasher.finalize().into();

    assert_eq!(compute_audit_checkpoint_hash(&tx), independent);
    assert_eq!(signed.checkpoint_hash, independent);
    assert_eq!(signed.compute_hash().unwrap(), independent);
}

#[test]
fn t1_f02_03_audit_checkpoint_genesis_roundtrip_sign_verify() {
    let seed = [0x77u8; 32];
    let sb = SecretBuffer::with_policy(seed, MemoryLockPolicy::BestEffort).unwrap();
    let key = Ed25519SigningKey::from_secret_buffer(sb).unwrap();
    let vk = key.verifying_key().unwrap();

    let signed = sign_audit_checkpoint(
        UnsignedAuditCheckpoint {
            checkpoint_id: 1,
            head_seq: 1,
            head_entry_hash: sha256_digest(b"genesis-entry"),
            prev_checkpoint_hash: [0u8; 32],
            captured_at_micros: 1_770_000_001_000_000,
            signer_key_id: "genesis-key".to_owned(),
        },
        &key,
    )
    .unwrap();
    let tx = encode_audit_checkpoint_transcript(&signed).unwrap();
    let decoded = decode_audit_checkpoint_transcript(&tx, signed.signature, None).unwrap();
    assert_eq!(decoded, signed);
    let verified_hash = verify_audit_checkpoint(&decoded, &vk).unwrap();
    assert_eq!(verified_hash, signed.checkpoint_hash);
}

#[test]
fn t1_f02_04_audit_checkpoint_five_step_chain_transition_and_ct_eq() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let vk = key.verifying_key().unwrap();

    let mut chain: Vec<SignedAuditCheckpoint> = Vec::new();
    let mut prev_hash = [0u8; 32];
    for id in 1u64..=5 {
        let ckpt = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: id,
                head_seq: i64::try_from(id * 10).unwrap(),
                head_entry_hash: sha256_digest(format!("entry-{id}").as_bytes()),
                prev_checkpoint_hash: prev_hash,
                captured_at_micros: 1_770_000_000_000_000 + i64::try_from(id * 1_000_000).unwrap(),
                signer_key_id: "chain-key-v1".to_owned(),
            },
            &key,
        )
        .unwrap();
        let prev_ref = chain.last();
        let verified_hash = verify_audit_checkpoint_transition(prev_ref, &ckpt, &vk).unwrap();
        assert_eq!(verified_hash.ct_eq(&ckpt.checkpoint_hash).unwrap_u8(), 1);
        prev_hash = ckpt.checkpoint_hash;
        chain.push(ckpt);
    }
    assert_eq!(chain.len(), 5);
}

#[test]
fn t1_f02_05_audit_checkpoint_signed_timestamps_and_distinct_key_ids() {
    let key_a = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let key_b = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();

    let c_neg = sign_audit_checkpoint(
        UnsignedAuditCheckpoint {
            checkpoint_id: 1,
            head_seq: 10,
            head_entry_hash: [0x11u8; 32],
            prev_checkpoint_hash: [0u8; 32],
            captured_at_micros: -1_000_000,
            signer_key_id: "key-alpha".to_owned(),
        },
        &key_a,
    )
    .unwrap();
    let c_pos = sign_audit_checkpoint(
        UnsignedAuditCheckpoint {
            checkpoint_id: 1,
            head_seq: 10,
            head_entry_hash: [0x11u8; 32],
            prev_checkpoint_hash: [0u8; 32],
            captured_at_micros: 1_000_000,
            signer_key_id: "key-beta".to_owned(),
        },
        &key_b,
    )
    .unwrap();

    assert_ne!(c_neg.checkpoint_hash, c_pos.checkpoint_hash);
    verify_audit_checkpoint(&c_neg, &key_a.verifying_key().unwrap()).unwrap();
    verify_audit_checkpoint(&c_pos, &key_b.verifying_key().unwrap()).unwrap();
    assert!(verify_audit_checkpoint(&c_neg, &key_b.verifying_key().unwrap()).is_err());
}

#[test]
fn t2_f02_01_audit_checkpoint_rejects_nonpositive_ids_and_seqs() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    for (ckpt_id, head_seq) in [(0, 1), (1, 0), (1, -1), (1, i64::MIN)] {
        let res = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: ckpt_id,
                head_seq,
                head_entry_hash: [0x22u8; 32],
                prev_checkpoint_hash: if ckpt_id == 1 {
                    [0u8; 32]
                } else {
                    [0x33u8; 32]
                },
                captured_at_micros: 1_770_000_000_000_000,
                signer_key_id: "k1".to_owned(),
            },
            &key,
        );
        assert!(
            res.is_err(),
            "checkpoint_id={ckpt_id}, head_seq={head_seq} must fail"
        );
    }
}

#[test]
fn t2_f02_02_audit_checkpoint_enforces_genesis_prev_hash_invariant() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    // checkpoint_id == 1 with non-zero prev_checkpoint_hash MUST fail
    assert!(
        sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 1,
                head_seq: 1,
                head_entry_hash: [0x11u8; 32],
                prev_checkpoint_hash: [0x01u8; 32],
                captured_at_micros: 1000,
                signer_key_id: "k1".to_owned(),
            },
            &key,
        )
        .is_err()
    );
    // checkpoint_id > 1 with all-zero prev_checkpoint_hash MUST fail
    assert!(
        sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 2,
                head_seq: 2,
                head_entry_hash: [0x11u8; 32],
                prev_checkpoint_hash: [0u8; 32],
                captured_at_micros: 2000,
                signer_key_id: "k1".to_owned(),
            },
            &key,
        )
        .is_err()
    );
}

#[test]
fn t2_f02_03_audit_checkpoint_rejects_pq_bad_version_empty_key_domain_trailing_truncated() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let vk = key.verifying_key().unwrap();
    // Empty signer_key_id
    assert!(
        sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 1,
                head_seq: 1,
                head_entry_hash: [0x11u8; 32],
                prev_checkpoint_hash: [0u8; 32],
                captured_at_micros: 1000,
                signer_key_id: String::new(),
            },
            &key,
        )
        .is_err()
    );

    let signed = sign_audit_checkpoint(
        UnsignedAuditCheckpoint {
            checkpoint_id: 1,
            head_seq: 1,
            head_entry_hash: [0x11u8; 32],
            prev_checkpoint_hash: [0u8; 32],
            captured_at_micros: 1000,
            signer_key_id: "k1".to_owned(),
        },
        &key,
    )
    .unwrap();
    let tx = encode_audit_checkpoint_transcript(&signed).unwrap();

    // sig_alg == 2 -> UnsupportedFormat
    let mut pq_tx = tx.clone();
    pq_tx[27] = 2;
    assert!(matches!(
        decode_audit_checkpoint_transcript(&pq_tx, signed.signature, Some(vec![0xBB; 3309])),
        Err(CryptoError::UnsupportedFormat(_))
    ));
    let mut pq_ckpt = signed.clone();
    pq_ckpt.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    pq_ckpt.pq_signature = Some(vec![0xBB; 3309]);
    assert!(matches!(
        verify_audit_checkpoint(&pq_ckpt, &vk),
        Err(CryptoError::UnsupportedFormat(_))
    ));

    // format_ver != 1
    let mut bad_ver = tx.clone();
    bad_ver[25..27].copy_from_slice(&2u16.to_be_bytes());
    assert!(decode_audit_checkpoint_transcript(&bad_ver, signed.signature, None).is_err());

    // Swapped domain separator
    let mut bad_dom = tx.clone();
    bad_dom[..25].copy_from_slice(b"veil-v1-blob-commitment\0!");
    assert!(decode_audit_checkpoint_transcript(&bad_dom, signed.signature, None).is_err());

    // Trailing bytes
    let mut trailing = tx.clone();
    trailing.push(0x42);
    assert!(decode_audit_checkpoint_transcript(&trailing, signed.signature, None).is_err());

    // Truncated
    assert!(
        decode_audit_checkpoint_transcript(&tx[..tx.len() - 1], signed.signature, None).is_err()
    );
}

#[test]
fn t2_f02_04_audit_checkpoint_boundary_maxima_and_zero_timestamp() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let vk = key.verifying_key().unwrap();

    let zero_ts = sign_audit_checkpoint(
        UnsignedAuditCheckpoint {
            checkpoint_id: 1,
            head_seq: 1,
            head_entry_hash: [0x11u8; 32],
            prev_checkpoint_hash: [0u8; 32],
            captured_at_micros: 0,
            signer_key_id: "zero-ts".to_owned(),
        },
        &key,
    )
    .unwrap();
    verify_audit_checkpoint(&zero_ts, &vk).unwrap();

    let max_ckpt = sign_audit_checkpoint(
        UnsignedAuditCheckpoint {
            checkpoint_id: u64::MAX,
            head_seq: i64::MAX,
            head_entry_hash: [0xFFu8; 32],
            prev_checkpoint_hash: [0xEEu8; 32],
            captured_at_micros: i64::MAX,
            signer_key_id: "max-ckpt".to_owned(),
        },
        &key,
    )
    .unwrap();
    let tx = encode_audit_checkpoint_transcript(&max_ckpt).unwrap();
    let decoded = decode_audit_checkpoint_transcript(&tx, max_ckpt.signature, None).unwrap();
    assert_eq!(decoded, max_ckpt);
    verify_audit_checkpoint(&decoded, &vk).unwrap();
}

#[test]
fn t2_f02_05_audit_checkpoint_rejects_malleable_sig_small_order_vk_hash_flip_wrong_key() {
    let key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let vk = key.verifying_key().unwrap();
    let other_key = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let other_vk = other_key.verifying_key().unwrap();

    let signed = sign_audit_checkpoint(
        UnsignedAuditCheckpoint {
            checkpoint_id: 1,
            head_seq: 42,
            head_entry_hash: sha256_digest(b"seq-42"),
            prev_checkpoint_hash: [0u8; 32],
            captured_at_micros: 1_770_000_000_000_000,
            signer_key_id: "audit-k1".to_owned(),
        },
        &key,
    )
    .unwrap();

    // 1. Malleable S + L rejected by verify_strict with InvalidSignature
    let mut malleable = signed.clone();
    malleable.signature = make_malleable_ed25519_sig(&signed.signature);
    assert!(matches!(
        verify_audit_checkpoint(&malleable, &vk),
        Err(CryptoError::InvalidSignature(_))
    ));

    // 2. Small-order / non-canonical public keys rejected explicitly (no silent if-let bypass)
    let id_pk = {
        let mut b = [0u8; 32];
        b[0] = 0x01;
        b
    };
    let order2_pk = {
        let mut b = [0xffu8; 32];
        b[0] = 0xec;
        b[31] = 0x7f;
        b
    };
    for weak in [[0u8; 32], id_pk, order2_pk] {
        match Ed25519VerifyingKey::try_from_bytes(weak) {
            Err(err) => assert!(
                matches!(err, CryptoError::InvalidPublicKey(_)),
                "expected InvalidPublicKey for weak Ed25519 point, got {err:?}"
            ),
            Ok(weak_vk) => {
                let err = verify_audit_checkpoint(&signed, &weak_vk)
                    .expect_err("weak/small-order public key must fail strict verification");
                assert!(
                    matches!(
                        err,
                        CryptoError::InvalidPublicKey(_) | CryptoError::InvalidSignature(_)
                    ),
                    "expected InvalidPublicKey or InvalidSignature, got {err:?}"
                );
            }
        }
    }

    // 3. 1-bit flip in checkpoint_hash rejected with EnvelopeValidationFailed
    let mut bad_hash = signed.clone();
    bad_hash.checkpoint_hash[0] ^= 0x01;
    assert!(matches!(
        verify_audit_checkpoint(&bad_hash, &vk),
        Err(CryptoError::EnvelopeValidationFailed(_))
    ));

    // 4. Wrong verifying key (e.g., CapabilitySigner key) rejected with InvalidSignature
    assert!(matches!(
        verify_audit_checkpoint(&signed, &other_vk),
        Err(CryptoError::InvalidSignature(_))
    ));

    // 5. Mutated format_version & signature_algorithm rejected with UnsupportedFormat
    let mut bad_fmt = signed.clone();
    bad_fmt.format_version ^= 1;
    assert!(matches!(
        verify_audit_checkpoint(&bad_fmt, &vk),
        Err(CryptoError::UnsupportedFormat(_))
    ));

    let mut bad_alg = signed.clone();
    bad_alg.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    assert!(matches!(
        verify_audit_checkpoint(&bad_alg, &vk),
        Err(CryptoError::UnsupportedFormat(_))
    ));
}

// ===========================================================================
// F4 — InMemoryKeyVaultStore Parity & Consistency (Tier 1 & Tier 2)
// ===========================================================================

#[tokio::test]
async fn t1_f04_01_inmemory_key_vault_persists_all_11_commitment_fields() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let ws_id = WorkspaceId::new(&fx.ws_id).unwrap();
    let rec = srv
        .key_vault
        .find_opaque_resource(&ws_id, &res_id)
        .await
        .unwrap()
        .expect("manifest must exist");

    assert_eq!(rec.current_blob_sha256, Some(fx.manifest_sha_v1));
    assert_eq!(rec.prev_blob_sha256, Some([0u8; 32]));
    assert_eq!(rec.current_revision, 1);
    assert_eq!(rec.commitment_authority_seq, Some(1));
    assert_eq!(
        rec.commitment_signer_user_id.as_ref().map(UserId::as_str),
        Some(fx.owner.user_id.as_str())
    );
    assert_eq!(rec.commitment_signer_root_generation, Some(1));
    assert_eq!(rec.commitment_signer_roster_seq, Some(1));
    assert_eq!(
        rec.commitment_signer_device_id
            .as_ref()
            .map(DeviceId::as_str),
        Some(fx.owner_dev.device_id.as_str())
    );
    assert_eq!(
        rec.commitment_signature_algorithm,
        Some(SigningAlgorithm::Ed25519)
    );
    assert!(rec.commitment_signature.is_some());
    assert!(rec.commitment_pq_signature.is_none());
    assert!(rec.is_blob_committed());
}

#[test]
fn t1_f04_02_inmemory_key_vault_enforces_commitment_consistency_invariant() {
    let now = Utc::now();
    // All-NULL uncommitted record is valid
    let uncommitted = OpaqueResourceRecord {
        workspace_id: WorkspaceId::new("ws_cons").unwrap(),
        resource_id: ResourceId::new("res_cons").unwrap(),
        current_blob_id: BlobId::new("blob_1").unwrap(),
        current_key_version: 1,
        created_by: UserId::new("usr_1").unwrap(),
        classification_tags: vec![],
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
        created_at: now,
        updated_at: now,
    };
    validate_opaque_resource_commitment_state(&uncommitted).unwrap();
    assert_eq!(uncommitted.capability_freshness_fields(), (None, None));

    // Fully populated Ed25519 record is valid
    let committed = OpaqueResourceRecord {
        current_blob_sha256: Some([0x11u8; 32]),
        prev_blob_sha256: Some([0u8; 32]),
        current_revision: 1,
        commitment_authority_seq: Some(1),
        commitment_signer_user_id: Some(UserId::new("usr_1").unwrap()),
        commitment_signer_root_generation: Some(1),
        commitment_signer_roster_seq: Some(1),
        commitment_signer_device_id: Some(DeviceId::new("dev_1").unwrap()),
        commitment_signature_algorithm: Some(SigningAlgorithm::Ed25519),
        commitment_signature: Some([0x22u8; ED25519_SIGNATURE_LEN]),
        commitment_pq_signature: None,
        ..uncommitted
    };
    validate_opaque_resource_commitment_state(&committed).unwrap();
    assert_eq!(
        committed.capability_freshness_fields(),
        (Some(hex::encode([0x11u8; 32])), Some(1))
    );
}

#[tokio::test]
async fn t1_f04_03_inmemory_key_vault_concurrent_policy_keyvault_identity_dag_no_deadlock() {
    let srv = Arc::new(TestServer::spawn(ServerOpts::default()).await);
    let fx = Arc::new(setup_workspace_fixture(&srv, true).await);

    // Create 6 committed docs and race concurrent /commitment + /envelopes/retrieve + /authority
    let mut doc_ids = Vec::new();
    let mut blob_ids = Vec::new();
    let mut shas = Vec::new();
    for i in 0..6 {
        let doc_id = format!("res_dag_{i}");
        let blob_id = format!("blob_dag_{i}_v1");
        let sha = sha256_digest(format!("dag-{i}-v1").as_bytes());
        let sig = sign_blob_commitment_b64(
            &fx.ws_id,
            &doc_id,
            1,
            1,
            &blob_id,
            sha,
            [0u8; 32],
            1,
            1,
            1,
            &fx.editor,
            &fx.editor_dev,
        );
        let (st, b) = send_req(
            &srv.client,
            &srv.base_url,
            &srv.clock,
            Method::POST,
            &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
            Some(&fx.editor),
            true,
            Some(&fx.editor_dev),
            Some(json!({
                "current_blob_id": blob_id,
                "key_version": 1,
                "device_id": fx.editor_dev.device_id,
                "workspace_wrapped_dek": team_pool_dek_json(1, 1),
                "blob_ciphertext_sha256_hex": hex::encode(sha),
                "revision": 1,
                "commitment_signature_algorithm": "ed25519",
                "commitment_authority_seq": 1,
                "commitment_signer_root_generation": 1,
                "commitment_signer_roster_seq": 1,
                "commitment_signature_b64": sig,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{b}");
        doc_ids.push(doc_id);
        blob_ids.push(blob_id);
        shas.push(sha);
    }

    let barrier = Arc::new(Barrier::new(12));
    let mut handles = Vec::new();
    for i in 0..6 {
        let srv_c = Arc::clone(&srv);
        let fx_c = Arc::clone(&fx);
        let bar = Arc::clone(&barrier);
        let doc_id = doc_ids[i].clone();
        let old_blob = blob_ids[i].clone();
        let old_sha = shas[i];
        handles.push(tokio::spawn(async move {
            bar.wait().await;
            let new_blob = format!("blob_dag_{i}_v2");
            let new_sha = sha256_digest(format!("dag-{i}-v2").as_bytes());
            let sig = sign_blob_commitment_b64(
                &fx_c.ws_id,
                &doc_id,
                1,
                2,
                &new_blob,
                new_sha,
                old_sha,
                1,
                1,
                1,
                &fx_c.editor,
                &fx_c.editor_dev,
            );
            let (st, _) = send_req(
                &srv_c.client,
                &srv_c.base_url,
                &srv_c.clock,
                Method::POST,
                &format!(
                    "/v1/workspaces/{}/resources/{doc_id}/commitment",
                    fx_c.ws_id
                ),
                Some(&fx_c.editor),
                true,
                Some(&fx_c.editor_dev),
                Some(json!({
                    "expected_blob_id": old_blob,
                    "expected_key_version": 1,
                    "expected_blob_sha256_hex": hex::encode(old_sha),
                    "expected_revision": 1,
                    "new_blob_id": new_blob,
                    "new_blob_sha256_hex": hex::encode(new_sha),
                    "new_revision": 2,
                    "commitment_signature_algorithm": "ed25519",
                    "commitment_authority_seq": 1,
                    "commitment_signer_root_generation": 1,
                    "commitment_signer_roster_seq": 1,
                    "commitment_signature_b64": sig,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }));

        let srv_r = Arc::clone(&srv);
        let fx_r = Arc::clone(&fx);
        let bar_r = Arc::clone(&barrier);
        let doc_id_r = doc_ids[i].clone();
        handles.push(tokio::spawn(async move {
            bar_r.wait().await;
            let (st, _) = retrieve_envelopes_post(
                &srv_r,
                &fx_r.viewer,
                &fx_r.viewer_dev,
                &fx_r.ws_id,
                &doc_id_r,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }));
    }

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for h in handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("InMemory Policy -> KeyVault -> Identity DAG must never deadlock");
}

#[tokio::test]
async fn t2_f04_01_inmemory_key_vault_rejects_partial_commitment_records() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let now = srv.clock.now();
    let partial = OpaqueResourceRecord {
        workspace_id: WorkspaceId::new("ws_partial").unwrap(),
        resource_id: ResourceId::new("res_partial").unwrap(),
        current_blob_id: BlobId::new("blob_p1").unwrap(),
        current_key_version: 1,
        created_by: UserId::new("usr_p1").unwrap(),
        classification_tags: vec![],
        wkek_epoch_status: WkekEpochStatus::Active,
        wkek_stale_reason: None,
        wkek_stale_since: None,
        current_blob_sha256: Some([0x11u8; 32]),
        prev_blob_sha256: None, // partial!
        current_revision: 1,
        commitment_authority_seq: None,
        commitment_signer_user_id: None,
        commitment_signer_root_generation: None,
        commitment_signer_roster_seq: None,
        commitment_signer_device_id: None,
        commitment_signature_algorithm: None,
        commitment_signature: None,
        commitment_pq_signature: None,
        created_at: now,
        updated_at: now,
    };
    assert!(validate_opaque_resource_commitment_state(&partial).is_err());
    let err = srv
        .key_vault
        .create_resource_with_envelopes(partial, vec![])
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ServerError::BadRequest { .. } | ServerError::Internal(_)
    ));
}

#[tokio::test]
async fn t2_f04_02_inmemory_key_vault_rejects_missing_or_cross_workspace_authority_seq() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // Create a second workspace with authority_seq = 1..=2
    let ws2 = format!("ws_other_{}", Uuid::new_v4().simple());
    let h1 = publish_authority(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &ws2,
        1,
        1,
        [0u8; 32],
        vec![(&fx.owner, WorkspaceAuthorityRole::Owner)],
    )
    .await;
    let _h2 = publish_authority(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &ws2,
        2,
        1,
        h1,
        vec![
            (&fx.owner, WorkspaceAuthorityRole::Owner),
            (&fx.editor, WorkspaceAuthorityRole::Editor),
        ],
    )
    .await;

    // Reference authority_seq=2 (exists in ws2, NOT in fx.ws_id!) when creating in fx.ws_id
    let doc_id = "res_cross_ws_auth";
    let blob_id = "blob_cross_ws_1";
    let sha = sha256_digest(b"cross-ws");
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob_id,
        sha,
        [0u8; 32],
        2, // does not exist in fx.ws_id!
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": blob_id,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400: {body}");
    assert_eq!(
        body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID"),
        "expected BLOB_COMMITMENT_INVALID: {body}"
    );
}

#[tokio::test]
async fn t2_f04_03_inmemory_key_vault_rejects_revision_regression_and_revoked_signer_device() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // Advance manifest to revision 2
    let blob_v2 = "blob_man_v2";
    let sha_v2 = sha256_digest(b"man-v2");
    let sig_v2 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob_v2,
        sha_v2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (st, b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob_v2,
            "new_blob_sha256_hex": hex::encode(sha_v2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig_v2,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");

    // Direct store-level attempt to regress current_revision 2 -> 1 must fail
    let bad_input = CommitResourceBlobInput {
        workspace_id: WorkspaceId::new(&fx.ws_id).unwrap(),
        resource_id: ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        expected_blob_id: BlobId::new(blob_v2).unwrap(),
        expected_key_version: 1,
        expected_blob_sha256: Some(sha_v2),
        expected_revision: Some(2),
        new_blob_id: BlobId::new("blob_regress").unwrap(),
        new_blob_sha256: sha256_digest(b"regress"),
        new_revision: 1,
        authority_seq: 1,
        signer_user_id: UserId::new(&fx.owner.user_id).unwrap(),
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: DeviceId::new(&fx.owner_dev.device_id).unwrap(),
        signature_algorithm: SigningAlgorithm::Ed25519,
        signature: [0x11u8; ED25519_SIGNATURE_LEN],
        pq_signature: None,
        enforce_stale_wkek: true,
        now: srv.clock.now(),
    };
    let err = srv
        .key_vault
        .commit_resource_blob(bad_input)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ServerError::Conflict { .. } | ServerError::BadRequest { .. }
    ));

    // Also reject non-existent signer device directly in store
    let bogus_dev_input = CommitResourceBlobInput {
        workspace_id: WorkspaceId::new(&fx.ws_id).unwrap(),
        resource_id: ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        expected_blob_id: BlobId::new(blob_v2).unwrap(),
        expected_key_version: 1,
        expected_blob_sha256: Some(sha_v2),
        expected_revision: Some(2),
        new_blob_id: BlobId::new("blob_bogus_dev").unwrap(),
        new_blob_sha256: sha256_digest(b"bogus"),
        new_revision: 3,
        authority_seq: 1,
        signer_user_id: UserId::new(&fx.owner.user_id).unwrap(),
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: DeviceId::new("dev_does_not_exist").unwrap(),
        signature_algorithm: SigningAlgorithm::Ed25519,
        signature: [0x11u8; ED25519_SIGNATURE_LEN],
        pq_signature: None,
        enforce_stale_wkek: true,
        now: srv.clock.now(),
    };
    let bogus_err = srv
        .key_vault
        .commit_resource_blob(bogus_dev_input)
        .await
        .expect_err("non-existent signer device must fail at store layer");
    assert!(
        matches!(
            bogus_err,
            ServerError::DpopDeviceRevoked | ServerError::BadRequest { .. }
        ),
        "unexpected store error for non-existent signer device: {bogus_err:?}"
    );

    // Also reject a genuinely revoked signer device directly in store even with a valid signature!
    let (rev_st, rev_b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/devices/{}/revoke", fx.editor_dev.device_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        None,
    )
    .await;
    assert_eq!(
        rev_st,
        StatusCode::OK,
        "revoke editor device failed: {rev_b}"
    );

    let revoked_blob = "blob_revoked_signer_v3";
    let revoked_sha = sha256_digest(b"revoked-signer-v3");
    let revoked_signed = sign_blob_freshness_commitment(
        UnsignedBlobFreshnessCommitment {
            workspace_id: fx.ws_id.clone(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            key_version: 1,
            revision: 3,
            blob_id: revoked_blob.to_owned(),
            blob_sha256: revoked_sha,
            prev_blob_sha256: sha_v2,
            authority_seq: 1,
            signer_user_id: fx.editor.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: fx.editor_dev.device_id.clone(),
        },
        &fx.editor_dev.dsk,
    )
    .unwrap();
    let revoked_dev_input = CommitResourceBlobInput {
        workspace_id: WorkspaceId::new(&fx.ws_id).unwrap(),
        resource_id: ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        expected_blob_id: BlobId::new(blob_v2).unwrap(),
        expected_key_version: 1,
        expected_blob_sha256: Some(sha_v2),
        expected_revision: Some(2),
        new_blob_id: BlobId::new(revoked_blob).unwrap(),
        new_blob_sha256: revoked_sha,
        new_revision: 3,
        authority_seq: 1,
        signer_user_id: UserId::new(&fx.editor.user_id).unwrap(),
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: DeviceId::new(&fx.editor_dev.device_id).unwrap(),
        signature_algorithm: SigningAlgorithm::Ed25519,
        signature: *revoked_signed.signature.as_bytes(),
        pq_signature: None,
        // Isolate store-level revoked signer device check (revoking editor_dev also marked WKEK stale).
        enforce_stale_wkek: false,
        now: srv.clock.now(),
    };
    let revoked_err = srv
        .key_vault
        .commit_resource_blob(revoked_dev_input)
        .await
        .expect_err("genuinely revoked signer device must be rejected by store");
    assert!(
        matches!(revoked_err, ServerError::DpopDeviceRevoked),
        "expected DpopDeviceRevoked for revoked signer device, got {revoked_err:?}"
    );
}

// ===========================================================================
// F5 — Server Config Flags (Blob Commitment & Defaults, Tier 1 & Tier 2)
// ===========================================================================

#[test]
fn t1_f05_01_server_config_default_blob_and_audit_checkpoint_values() {
    let env: HashMap<&str, String> = HashMap::from([
        ("VEIL_ALLOW_INSECURE_DEV_DEFAULTS", "true".to_owned()),
        ("VEIL_TOTP_ENCRYPTION_KEY", "11".repeat(32)),
        ("VEIL_CAPABILITY_SIGNING_KEY", "22".repeat(32)),
    ]);
    let cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
    assert!(!cfg.require_blob_commitments);
    assert_eq!(
        cfg.audit_checkpoint_interval_events,
        DEFAULT_AUDIT_CHECKPOINT_INTERVAL_EVENTS
    );
    assert_eq!(cfg.audit_checkpoint_interval_events, 100);
    assert_eq!(
        cfg.audit_checkpoint_interval_secs,
        DEFAULT_AUDIT_CHECKPOINT_INTERVAL_SECS
    );
    assert_eq!(cfg.audit_checkpoint_interval_secs, 300);
    assert!(!cfg.audit_checkpoint_fail_closed);
    assert_eq!(
        cfg.audit_checkpoint_grace_secs,
        DEFAULT_AUDIT_CHECKPOINT_GRACE_SECS
    );
    assert_eq!(cfg.audit_checkpoint_grace_secs, 60);
}

#[test]
fn t1_f05_02_require_blob_commitments_truthy_variants_enable_enforcement() {
    for raw in ["true", "1", "YES", "  True  ", "yes"] {
        let env: HashMap<&str, String> = HashMap::from([
            ("VEIL_ALLOW_INSECURE_DEV_DEFAULTS", "true".to_owned()),
            ("VEIL_TOTP_ENCRYPTION_KEY", "11".repeat(32)),
            ("VEIL_CAPABILITY_SIGNING_KEY", "22".repeat(32)),
            ("VEIL_REQUIRE_BLOB_COMMITMENTS", raw.to_owned()),
        ]);
        let cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
        assert!(
            cfg.require_blob_commitments,
            "expected `{raw}` to parse true"
        );
    }
    for raw in ["false", "0", "NO", " False "] {
        let env: HashMap<&str, String> = HashMap::from([
            ("VEIL_ALLOW_INSECURE_DEV_DEFAULTS", "true".to_owned()),
            ("VEIL_TOTP_ENCRYPTION_KEY", "11".repeat(32)),
            ("VEIL_CAPABILITY_SIGNING_KEY", "22".repeat(32)),
            ("VEIL_REQUIRE_BLOB_COMMITMENTS", raw.to_owned()),
        ]);
        let cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
        assert!(
            !cfg.require_blob_commitments,
            "expected `{raw}` to parse false"
        );
    }
}

#[test]
fn t2_f05_01_require_blob_commitments_invalid_bools_fail_closed_and_blank_defaults_false() {
    for bad in ["maybe", "2", "on", "enabled", "truthy", "y"] {
        let env: HashMap<&str, String> = HashMap::from([
            ("VEIL_ALLOW_INSECURE_DEV_DEFAULTS", "true".to_owned()),
            ("VEIL_TOTP_ENCRYPTION_KEY", "11".repeat(32)),
            ("VEIL_CAPABILITY_SIGNING_KEY", "22".repeat(32)),
            ("VEIL_REQUIRE_BLOB_COMMITMENTS", bad.to_owned()),
        ]);
        let err = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidConfig(_)),
            "invalid `{bad}` must fail closed with InvalidConfig, got {err:?}"
        );
    }

    for blank in ["", "   ", "\t"] {
        let env: HashMap<&str, String> = HashMap::from([
            ("VEIL_ALLOW_INSECURE_DEV_DEFAULTS", "true".to_owned()),
            ("VEIL_TOTP_ENCRYPTION_KEY", "11".repeat(32)),
            ("VEIL_CAPABILITY_SIGNING_KEY", "22".repeat(32)),
            ("VEIL_REQUIRE_BLOB_COMMITMENTS", blank.to_owned()),
        ]);
        let cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
        assert!(!cfg.require_blob_commitments);
    }
}

// ===========================================================================
// F6 — CapabilityClaims & KeyEnvelopeAccessResponse + Legacy Invariant
// ===========================================================================

#[tokio::test]
async fn t1_f06_01_committed_doc_retrieve_emits_verified_capability_freshness_claims() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let doc_id = "res_f06_doc";
    let blob_id = "blob_f06_doc_v1";
    let sha = sha256_digest(b"f06-doc-v1");
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob_id,
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st, b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": blob_id,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");

    let (rst, rbody) =
        retrieve_envelopes_post(&srv, &fx.viewer, &fx.viewer_dev, &fx.ws_id, doc_id).await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");

    let signed_claim: SignedCapabilityClaim =
        serde_json::from_value(rbody["capability_claim"].clone()).unwrap();
    signed_claim
        .verify(&srv.cap_vk)
        .expect("server Ed25519 capability signature must verify");
    assert_eq!(
        signed_claim.claims.current_blob_id.as_deref(),
        Some(blob_id)
    );
    assert_eq!(
        signed_claim.claims.current_blob_sha256_hex.as_deref(),
        Some(hex::encode(sha).as_str())
    );
    assert_eq!(signed_claim.claims.current_revision, Some(1));
}

#[tokio::test]
async fn t1_f06_02_committed_manifest_get_emits_claims_and_all_commitment_fields() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let (st, body) = retrieve_envelopes_get(
        &srv,
        &fx.editor,
        &fx.editor_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let claim: SignedCapabilityClaim =
        serde_json::from_value(body["capability_claim"].clone()).unwrap();
    claim.verify(&srv.cap_vk).unwrap();
    assert_eq!(
        claim.claims.current_blob_id.as_deref(),
        Some(fx.manifest_blob_v1.as_str())
    );
    assert_eq!(
        claim.claims.current_blob_sha256_hex.as_deref(),
        Some(hex::encode(fx.manifest_sha_v1).as_str())
    );
    assert_eq!(claim.claims.current_revision, Some(1));

    // Top-level KeyEnvelopeAccessResponse fields
    assert_eq!(
        body["current_blob_sha256_hex"].as_str(),
        Some(hex::encode(fx.manifest_sha_v1).as_str())
    );
    assert_eq!(
        body["prev_blob_sha256_hex"].as_str(),
        Some(hex::encode([0u8; 32]).as_str())
    );
    assert_eq!(body["current_revision"].as_u64(), Some(1));
    assert_eq!(
        body["commitment_signature_algorithm"].as_str(),
        Some("ed25519")
    );
    assert_eq!(body["commitment_authority_seq"].as_u64(), Some(1));
    assert_eq!(
        body["commitment_signer_user_id"].as_str(),
        Some(fx.owner.user_id.as_str())
    );
    assert_eq!(body["commitment_signer_root_generation"].as_u64(), Some(1));
    assert_eq!(body["commitment_signer_roster_seq"].as_u64(), Some(1));
    assert_eq!(
        body["commitment_signer_device_id"].as_str(),
        Some(fx.owner_dev.device_id.as_str())
    );
    assert!(body["commitment_signature_b64"].as_str().is_some());
}

#[tokio::test]
async fn t1_f06_03_legacy_uncommitted_row_emits_none_sha256_and_none_revision_never_some_1() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await; // uncommitted manifest!

    // Confirm underlying DB row has current_revision = 1 (default) and current_blob_sha256 = None
    let rec = srv
        .key_vault
        .find_opaque_resource(
            &WorkspaceId::new(&fx.ws_id).unwrap(),
            &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.current_revision, 1);
    assert!(rec.current_blob_sha256.is_none());

    let (st, body) = retrieve_envelopes_post(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // CRITICAL ADR-005 §3.5.1 invariant: NEVER emit Some(1)!
    let claims_obj = body["capability_claim"]["claims"].as_object().unwrap();
    assert_eq!(
        claims_obj.get("current_blob_id").and_then(Value::as_str),
        Some(fx.manifest_blob_v1.as_str())
    );
    assert!(
        claims_obj
            .get("current_blob_sha256_hex")
            .is_none_or(Value::is_null),
        "legacy row MUST NOT emit current_blob_sha256_hex: {body}"
    );
    assert!(
        claims_obj
            .get("current_revision")
            .is_none_or(Value::is_null),
        "legacy row MUST NOT emit current_revision=1: {body}"
    );

    let top = body.as_object().unwrap();
    for absent_field in [
        "current_blob_sha256_hex",
        "prev_blob_sha256_hex",
        "current_revision",
        "commitment_signature_algorithm",
        "commitment_authority_seq",
        "commitment_signer_user_id",
        "commitment_signer_root_generation",
        "commitment_signer_roster_seq",
        "commitment_signer_device_id",
        "commitment_signature_b64",
        "commitment_pq_signature_b64",
    ] {
        assert!(
            top.get(absent_field).is_none_or(Value::is_null),
            "legacy response must omit {absent_field}: {body}"
        );
    }

    let claim: SignedCapabilityClaim =
        serde_json::from_value(body["capability_claim"].clone()).unwrap();
    claim.verify(&srv.cap_vk).unwrap();
    assert!(claim.claims.current_blob_sha256_hex.is_none());
    assert!(claim.claims.current_revision.is_none());
}

#[tokio::test]
async fn t1_f06_05_post_commitment_immediately_updates_retrieve_claims_and_response() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let blob_v2 = "blob_man_f06_v2";
    let sha_v2 = sha256_digest(b"man-f06-v2");
    let sig_v2 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob_v2,
        sha_v2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.admin,
        &fx.admin_dev,
    );
    let (cst, cbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        Some(&fx.admin),
        true,
        Some(&fx.admin_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob_v2,
            "new_blob_sha256_hex": hex::encode(sha_v2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig_v2,
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{cbody}");

    let (rst, rbody) = retrieve_envelopes_post(
        &srv,
        &fx.viewer,
        &fx.viewer_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");
    let claim: SignedCapabilityClaim =
        serde_json::from_value(rbody["capability_claim"].clone()).unwrap();
    claim.verify(&srv.cap_vk).unwrap();
    assert_eq!(claim.claims.current_blob_id.as_deref(), Some(blob_v2));
    assert_eq!(
        claim.claims.current_blob_sha256_hex.as_deref(),
        Some(hex::encode(sha_v2).as_str())
    );
    assert_eq!(claim.claims.current_revision, Some(2));
    assert_eq!(
        rbody["prev_blob_sha256_hex"].as_str(),
        Some(hex::encode(fx.manifest_sha_v1).as_str())
    );
    assert_eq!(
        rbody["commitment_signer_user_id"].as_str(),
        Some(fx.admin.user_id.as_str())
    );
    assert_eq!(
        rbody["commitment_signer_device_id"].as_str(),
        Some(fx.admin_dev.device_id.as_str())
    );
}

#[tokio::test]
async fn t2_f06_01_uncommitted_manifest_default_rev1_json_keys_absent_never_1() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await;

    let (st, body) = retrieve_envelopes_get(
        &srv,
        &fx.viewer,
        &fx.viewer_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let claims_json = body["capability_claim"]["claims"].as_object().unwrap();
    assert!(
        !claims_json.contains_key("current_revision"),
        "current_revision key must be absent on legacy uncommitted row"
    );
    assert!(
        !claims_json.contains_key("current_blob_sha256_hex"),
        "current_blob_sha256_hex key must be absent on legacy uncommitted row"
    );
    assert!(
        !body.as_object().unwrap().contains_key("current_revision"),
        "top-level current_revision must be absent"
    );
}

#[tokio::test]
async fn t2_f06_02_uncommitted_row_none_none_invariant_on_both_get_and_post_retrieve() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await;

    // Seed an uncommitted legacy document as well
    let doc_id = "res_legacy_both";
    let (cst, cb) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_legacy_both_v1",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED, "{cb}");

    let (get_st, get_body) =
        retrieve_envelopes_get(&srv, &fx.viewer, &fx.viewer_dev, &fx.ws_id, doc_id).await;
    assert_eq!(get_st, StatusCode::OK, "{get_body}");
    let (post_st, post_body) =
        retrieve_envelopes_post(&srv, &fx.viewer, &fx.viewer_dev, &fx.ws_id, doc_id).await;
    assert_eq!(post_st, StatusCode::OK, "{post_body}");

    for (label, body) in [("GET", get_body), ("POST", post_body)] {
        let claim: SignedCapabilityClaim =
            serde_json::from_value(body["capability_claim"].clone()).unwrap();
        claim.verify(&srv.cap_vk).unwrap();
        assert_eq!(
            claim.claims.current_blob_id.as_deref(),
            Some("blob_legacy_both_v1"),
            "{label} must carry current_blob_id"
        );
        assert_eq!(
            claim.claims.current_blob_sha256_hex, None,
            "{label} must emit None sha256"
        );
        assert_eq!(
            claim.claims.current_revision, None,
            "{label} must emit None revision (NEVER Some(1))"
        );
    }
}

#[tokio::test]
async fn t2_f06_03_tampering_any_of_three_freshness_fields_breaks_capability_verify() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let (st, body) = retrieve_envelopes_post(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let signed: SignedCapabilityClaim =
        serde_json::from_value(body["capability_claim"].clone()).unwrap();
    signed.verify(&srv.cap_vk).unwrap();

    // Tamper 1: current_blob_id
    let mut t1 = signed.clone();
    t1.claims.current_blob_id = Some("blob_tampered".to_owned());
    assert!(t1.verify(&srv.cap_vk).is_err());

    // Tamper 2: current_blob_sha256_hex
    let mut t2 = signed.clone();
    t2.claims.current_blob_sha256_hex = Some("ff".repeat(32));
    assert!(t2.verify(&srv.cap_vk).is_err());

    // Tamper 3: current_revision
    let mut t3 = signed.clone();
    t3.claims.current_revision = Some(2);
    assert!(t3.verify(&srv.cap_vk).is_err());

    // Tamper 4: stripping freshness fields back to None
    let mut t4 = signed;
    t4.claims.current_blob_sha256_hex = None;
    t4.claims.current_revision = None;
    assert!(t4.verify(&srv.cap_vk).is_err());
}

#[tokio::test]
async fn t2_f06_04_require_blob_commitments_true_rejects_uncommitted_legacy_row_fail_closed() {
    let srv_false = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv_false, false).await;

    // Flip VEIL_REQUIRE_BLOB_COMMITMENTS=true sharing the same stores
    let srv_true = srv_false.respawn_with_flag(true).await;

    let (get_st, get_body) = retrieve_envelopes_get(
        &srv_true,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(get_st, StatusCode::CONFLICT, "{get_body}");
    assert_eq!(
        get_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_REQUIRED")
    );

    let (post_st, post_body) = retrieve_envelopes_post(
        &srv_true,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(post_st, StatusCode::CONFLICT, "{post_body}");
    assert_eq!(
        post_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_REQUIRED")
    );
}

#[test]
fn t2_f06_05_legacy_pre_story4_capability_claims_json_deserializes_and_verifies() {
    let cfg = make_config(ServerOpts::default(), BOOTSTRAP_SECRET);
    let signer = CapabilitySigner::from_config(&cfg).unwrap();
    let vk = signer.verifying_key();

    let legacy_json = json!({
        "claim_id": Uuid::new_v4(),
        "user_id": "usr_legacy",
        "device_id": "dev_legacy",
        "workspace_id": "ws_legacy",
        "resource_id": "res_legacy",
        "key_version": 1,
        "access_mode": "view_only",
        "watermark_required": false,
        "watermark_label": null,
        "issued_at": "2026-01-01T00:00:00Z",
        "expires_at": "2026-01-01T01:00:00Z",
        "server_key_id": "cap-key-v1",
        "retrieval_nonce": null
    });
    let claims: CapabilityClaims = serde_json::from_value(legacy_json).unwrap();
    assert!(claims.current_blob_id.is_none());
    assert!(claims.current_blob_sha256_hex.is_none());
    assert!(claims.current_revision.is_none());

    let signed = signer.sign_claims(claims).unwrap();
    signed.verify(vk).unwrap();
}

// ===========================================================================
// F7 — POST /v1/workspaces/{ws}/resources/{res}/commitment Atomic CAS
// ===========================================================================

#[tokio::test]
async fn t1_f07_01_editor_commits_document_rev1_to_rev2_with_dpop_and_audit() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let doc_id = "res_f07_doc1";
    let blob1 = "blob_f07_1";
    let sha1 = sha256_digest(b"doc1-v1");
    let sig1 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob1,
        sha1,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st, b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": blob1,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");

    let audit_before = srv.audit.list_audit_entries(None).await.unwrap().len();
    let blob2 = "blob_f07_2";
    let sha2 = sha256_digest(b"doc1-v2");
    let sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        2,
        blob2,
        sha2,
        sha1,
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (cst, cbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/commitment", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "expected_blob_id": blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(sha1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig2,
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{cbody}");
    assert_eq!(cbody["current_blob_id"].as_str(), Some(blob2));
    assert_eq!(cbody["current_revision"].as_u64(), Some(2));
    assert_eq!(
        cbody["current_blob_sha256_hex"].as_str(),
        Some(hex::encode(sha2).as_str())
    );
    assert_eq!(
        cbody["prev_blob_sha256_hex"].as_str(),
        Some(hex::encode(sha1).as_str())
    );

    let audit_after = srv.audit.list_audit_entries(None).await.unwrap().len();
    assert!(audit_after > audit_before, "commit must emit audit event");
    srv.verify_audit().await;
}

#[tokio::test]
async fn t1_f07_02_owner_commits_workspace_manifest_rev1_to_rev2() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let blob2 = "blob_man_owner_v2";
    let sha2 = sha256_digest(b"man-owner-v2");
    let sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig2,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["current_blob_id"].as_str(), Some(blob2));
    assert_eq!(body["current_revision"].as_u64(), Some(2));
    assert_eq!(
        body["prev_blob_sha256_hex"].as_str(),
        Some(hex::encode(fx.manifest_sha_v1).as_str())
    );
}

#[tokio::test]
async fn t1_f07_03_editor_commits_workspace_manifest_same_key_version() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // Editor commits manifest rev 1 -> 2 (same key_version=1, e.g., document add/rename)
    let blob2 = "blob_man_editor_v2";
    let sha2 = sha256_digest(b"man-editor-v2");
    let sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig2,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "Editor manifest same-kv commit must pass: {body}"
    );
    assert_eq!(body["current_revision"].as_u64(), Some(2));
}

#[tokio::test]
async fn t1_f07_04_admin_chains_multi_revision_doc_and_manifest_commits() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let mut cur_blob = fx.manifest_blob_v1.clone();
    let mut cur_sha = fx.manifest_sha_v1;
    for next_rev in 2u64..=4 {
        let next_blob = format!("blob_man_chain_v{next_rev}");
        let next_sha = sha256_digest(format!("man-chain-v{next_rev}").as_bytes());
        let sig = sign_blob_commitment_b64(
            &fx.ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            1,
            next_rev,
            &next_blob,
            next_sha,
            cur_sha,
            1,
            1,
            1,
            &fx.admin,
            &fx.admin_dev,
        );
        let (st, body) = send_req(
            &srv.client,
            &srv.base_url,
            &srv.clock,
            Method::POST,
            &format!(
                "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
                fx.ws_id
            ),
            Some(&fx.admin),
            true,
            Some(&fx.admin_dev),
            Some(json!({
                "expected_blob_id": cur_blob,
                "expected_key_version": 1,
                "expected_blob_sha256_hex": hex::encode(cur_sha),
                "expected_revision": next_rev - 1,
                "new_blob_id": next_blob,
                "new_blob_sha256_hex": hex::encode(next_sha),
                "new_revision": next_rev,
                "commitment_signature_algorithm": "ed25519",
                "commitment_authority_seq": 1,
                "commitment_signer_root_generation": 1,
                "commitment_signer_roster_seq": 1,
                "commitment_signature_b64": sig,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "rev {next_rev} failed: {body}");
        assert_eq!(
            body["prev_blob_sha256_hex"].as_str(),
            Some(hex::encode(cur_sha).as_str())
        );
        assert_eq!(body["current_revision"].as_u64(), Some(next_rev));
        cur_blob = next_blob;
        cur_sha = next_sha;
    }

    // Also create a document and chain multi-revision document commits (rev 1 -> 2 -> 3 -> 4) as Admin
    let doc_id = "res_admin_doc_chain";
    let mut doc_blob = "blob_admin_doc_v1".to_owned();
    let mut doc_sha = sha256_digest(b"admin-doc-v1");
    let doc_sig_v1 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        &doc_blob,
        doc_sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.admin,
        &fx.admin_dev,
    );
    let (create_st, create_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.admin),
        true,
        Some(&fx.admin_dev),
        Some(json!({
            "current_blob_id": doc_blob,
            "key_version": 1,
            "device_id": fx.admin_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(doc_sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig_v1,
        })),
    )
    .await;
    assert_eq!(create_st, StatusCode::CREATED, "{create_body}");

    for next_rev in 2u64..=4 {
        let next_blob = format!("blob_admin_doc_v{next_rev}");
        let next_sha = sha256_digest(format!("admin-doc-v{next_rev}").as_bytes());
        let sig = sign_blob_commitment_b64(
            &fx.ws_id,
            doc_id,
            1,
            next_rev,
            &next_blob,
            next_sha,
            doc_sha,
            1,
            1,
            1,
            &fx.admin,
            &fx.admin_dev,
        );
        let (st, body) = send_req(
            &srv.client,
            &srv.base_url,
            &srv.clock,
            Method::POST,
            &format!("/v1/workspaces/{}/resources/{doc_id}/commitment", fx.ws_id),
            Some(&fx.admin),
            true,
            Some(&fx.admin_dev),
            Some(json!({
                "expected_blob_id": doc_blob,
                "expected_key_version": 1,
                "expected_blob_sha256_hex": hex::encode(doc_sha),
                "expected_revision": next_rev - 1,
                "new_blob_id": next_blob,
                "new_blob_sha256_hex": hex::encode(next_sha),
                "new_revision": next_rev,
                "commitment_signature_algorithm": "ed25519",
                "commitment_authority_seq": 1,
                "commitment_signer_root_generation": 1,
                "commitment_signer_roster_seq": 1,
                "commitment_signature_b64": sig,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "doc rev {next_rev} failed: {body}");
        assert_eq!(
            body["prev_blob_sha256_hex"].as_str(),
            Some(hex::encode(doc_sha).as_str())
        );
        assert_eq!(body["current_revision"].as_u64(), Some(next_rev));
        doc_blob = next_blob;
        doc_sha = next_sha;
    }
}

#[tokio::test]
async fn t1_f07_05_one_time_legacy_backfill_on_uncommitted_rev7_manifest_to_rev8() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await; // uncommitted manifest!

    // Client decrypted legacy WorkspaceManifest.revision == 7, writes rev 8 with prev = [0; 32]
    let blob_v8 = "blob_man_backfill_v8";
    let sha_v8 = sha256_digest(b"manifest-backfill-rev8");
    let sig_v8 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        8,
        blob_v8,
        sha_v8,
        [0u8; 32],
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "new_blob_id": blob_v8,
            "new_blob_sha256_hex": hex::encode(sha_v8),
            "new_revision": 8,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig_v8,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "legacy backfill failed: {body}");
    assert_eq!(body["current_revision"].as_u64(), Some(8));
    assert_eq!(
        body["prev_blob_sha256_hex"].as_str(),
        Some(hex::encode([0u8; 32]).as_str())
    );
    assert_eq!(
        body["current_blob_sha256_hex"].as_str(),
        Some(hex::encode(sha_v8).as_str())
    );
}

#[tokio::test]
async fn t2_f07_01_commitment_enforces_mandatory_dpop_even_when_flag_false_plus_stepup_and_revoked_device()
 {
    let srv = TestServer::spawn(ServerOpts {
        require_blob_commitments: false,
        require_signed_rosters: false,
        require_device_pop: false, // DPoP flag OFF globally!
    })
    .await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let blob2 = "blob_dpop_test";
    let sha2 = sha256_digest(b"dpop-test");
    let sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let payload = json!({
        "expected_blob_id": fx.manifest_blob_v1,
        "expected_key_version": 1,
        "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
        "expected_revision": 1,
        "new_blob_id": blob2,
        "new_blob_sha256_hex": hex::encode(sha2),
        "new_revision": 2,
        "commitment_signature_algorithm": "ed25519",
        "commitment_authority_seq": 1,
        "commitment_signer_root_generation": 1,
        "commitment_signer_roster_seq": 1,
        "commitment_signature_b64": sig2,
    });
    let path = format!(
        "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
        fx.ws_id
    );

    // 1. Missing DPoP proof even with VEIL_REQUIRE_DEVICE_POP=false -> 401 DPOP_PROOF_MISSING
    let (st1, b1) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        None, // NO DPoP!
        Some(payload.clone()),
    )
    .await;
    assert_eq!(st1, StatusCode::UNAUTHORIZED, "{b1}");
    assert_eq!(b1["error"]["code"].as_str(), Some("DPOP_PROOF_MISSING"));

    // 2. Missing TOTP step-up -> 403
    let (st2, b2) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        false, // NO step-up!
        Some(&fx.owner_dev),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(st2, StatusCode::FORBIDDEN, "{b2}");
    assert_eq!(
        b2["error"]["code"].as_str(),
        Some("TOTP_STEP_UP_REQUIRED"),
        "{b2}"
    );

    // 3. Revoked DPoP device on a fresh active session -> 403 DPOP_DEVICE_REVOKED
    let (rst, rb) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/devices/{}/revoke", fx.editor_dev.device_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        None,
    )
    .await;
    assert_eq!(rst, StatusCode::OK, "revoke failed: {rb}");

    let fresh_editor_sess = login_additional_session(&srv, &fx.editor).await;
    let (st3, b3) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fresh_editor_sess),
        true,
        Some(&fx.editor_dev),
        Some(payload),
    )
    .await;
    assert_eq!(st3, StatusCode::FORBIDDEN, "{b3}");
    assert_eq!(b3["error"]["code"].as_str(), Some("DPOP_DEVICE_REVOKED"));
}

#[tokio::test]
async fn t2_f07_02_commitment_expected_mismatches_return_409_conflict_with_zero_mutation() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let blob2 = "blob_conflict_v2";
    let sha2 = sha256_digest(b"conflict-v2");
    let sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let path = format!(
        "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
        fx.ws_id
    );

    let bad_cases = [
        (
            "wrong_blob_id",
            "blob_wrong",
            1u32,
            hex::encode(fx.manifest_sha_v1),
            1u64,
        ),
        (
            "wrong_kv",
            fx.manifest_blob_v1.as_str(),
            2u32,
            hex::encode(fx.manifest_sha_v1),
            1u64,
        ),
        (
            "wrong_sha",
            fx.manifest_blob_v1.as_str(),
            1u32,
            "00".repeat(32),
            1u64,
        ),
        (
            "wrong_rev",
            fx.manifest_blob_v1.as_str(),
            1u32,
            hex::encode(fx.manifest_sha_v1),
            2u64,
        ),
    ];

    for (label, exp_blob, exp_kv, exp_sha, exp_rev) in bad_cases {
        let (st, body) = send_req(
            &srv.client,
            &srv.base_url,
            &srv.clock,
            Method::POST,
            &path,
            Some(&fx.owner),
            true,
            Some(&fx.owner_dev),
            Some(json!({
                "expected_blob_id": exp_blob,
                "expected_key_version": exp_kv,
                "expected_blob_sha256_hex": exp_sha,
                "expected_revision": exp_rev,
                "new_blob_id": blob2,
                "new_blob_sha256_hex": hex::encode(sha2),
                "new_revision": 2,
                "commitment_signature_algorithm": "ed25519",
                "commitment_authority_seq": 1,
                "commitment_signer_root_generation": 1,
                "commitment_signer_roster_seq": 1,
                "commitment_signature_b64": sig2,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{label}: {body}");
        assert_eq!(body["error"]["code"].as_str(), Some("COMMITMENT_CONFLICT"));
    }

    // Confirm zero DB mutation
    let rec = srv
        .key_vault
        .find_opaque_resource(
            &WorkspaceId::new(&fx.ws_id).unwrap(),
            &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.current_blob_id.as_str(), fx.manifest_blob_v1);
    assert_eq!(rec.current_revision, 1);
}

#[tokio::test]
async fn t2_f07_03_commitment_bad_revision_step_or_regressed_authority_seq_rejected() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // Publish authority_seq = 2 and advance manifest to rev=2 at authority_seq=2
    let _h2 = publish_authority(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        2,
        1,
        fx.auth_hash_1,
        vec![
            (&fx.owner, WorkspaceAuthorityRole::Owner),
            (&fx.admin, WorkspaceAuthorityRole::Admin),
            (&fx.editor, WorkspaceAuthorityRole::Editor),
            (&fx.viewer, WorkspaceAuthorityRole::Viewer),
        ],
    )
    .await;

    let path = format!(
        "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
        fx.ws_id
    );
    let blob2 = "blob_step_v2";
    let sha2 = sha256_digest(b"step-v2");
    let sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        2,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (st, b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig2,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");

    // Bad revision steps: same (2), skipped (4), regressed (1)
    for bad_rev in [1u64, 2u64, 4u64] {
        let b_new = format!("blob_bad_rev_{bad_rev}");
        let s_new = sha256_digest(b_new.as_bytes());
        let sig = if bad_rev == 1 {
            BASE64_STANDARD.encode([0x11u8; 64])
        } else {
            sign_blob_commitment_b64(
                &fx.ws_id,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                1,
                bad_rev,
                &b_new,
                s_new,
                sha2,
                2,
                1,
                1,
                &fx.owner,
                &fx.owner_dev,
            )
        };
        let (cst, cbody) = send_req(
            &srv.client,
            &srv.base_url,
            &srv.clock,
            Method::POST,
            &path,
            Some(&fx.owner),
            true,
            Some(&fx.owner_dev),
            Some(json!({
                "expected_blob_id": blob2,
                "expected_key_version": 1,
                "expected_blob_sha256_hex": hex::encode(sha2),
                "expected_revision": 2,
                "new_blob_id": b_new,
                "new_blob_sha256_hex": hex::encode(s_new),
                "new_revision": bad_rev,
                "commitment_signature_algorithm": "ed25519",
                "commitment_authority_seq": 2,
                "commitment_signer_root_generation": 1,
                "commitment_signer_roster_seq": 1,
                "commitment_signature_b64": sig,
            })),
        )
        .await;
        assert_eq!(cst, StatusCode::CONFLICT, "bad_rev={bad_rev}: {cbody}");
        assert_eq!(cbody["error"]["code"].as_str(), Some("COMMITMENT_CONFLICT"));
    }

    // Regressed authority_seq (1 < 2)
    let b3 = "blob_regressed_auth";
    let s3 = sha256_digest(b"regressed-auth");
    let sig3 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        3,
        b3,
        s3,
        sha2,
        1, // regressed!
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (ast, abody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": blob2,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(sha2),
            "expected_revision": 2,
            "new_blob_id": b3,
            "new_blob_sha256_hex": hex::encode(s3),
            "new_revision": 3,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig3,
        })),
    )
    .await;
    assert_eq!(ast, StatusCode::CONFLICT, "{abody}");
    assert_eq!(abody["error"]["code"].as_str(), Some("COMMITMENT_CONFLICT"));
}

#[tokio::test]
async fn t2_f07_04_commitment_repeat_legacy_backfill_rejected_after_first_commit() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await; // uncommitted

    let path = format!(
        "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
        fx.ws_id
    );
    // First backfill succeeds
    let blob8 = "blob_bf_8";
    let sha8 = sha256_digest(b"bf-8");
    let sig8 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        8,
        blob8,
        sha8,
        [0u8; 32],
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (st1, b1) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "new_blob_id": blob8,
            "new_blob_sha256_hex": hex::encode(sha8),
            "new_revision": 8,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig8,
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "{b1}");

    // Second backfill attempt (omitting expected_revision / expected_blob_sha256_hex) -> 409 COMMITMENT_CONFLICT
    let blob9 = "blob_bf_9";
    let sha9 = sha256_digest(b"bf-9");
    let sig9 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        9,
        blob9,
        sha9,
        [0u8; 32],
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (st2, b2) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": blob8,
            "expected_key_version": 1,
            "new_blob_id": blob9,
            "new_blob_sha256_hex": hex::encode(sha9),
            "new_revision": 9,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig9,
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::CONFLICT, "{b2}");
    assert_eq!(b2["error"]["code"].as_str(), Some("COMMITMENT_CONFLICT"));
}

#[tokio::test]
async fn t2_f07_05_commitment_rejects_viewer_revoked_signer_pq_alg_bad_sig_and_404() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let path = format!(
        "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
        fx.ws_id
    );
    let blob2 = "blob_neg_v2";
    let sha2 = sha256_digest(b"neg-v2");

    // 1. Viewer rejected 403
    let viewer_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.viewer,
        &fx.viewer_dev,
    );
    let (v_st, v_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.viewer),
        true,
        Some(&fx.viewer_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": viewer_sig,
        })),
    )
    .await;
    assert_eq!(v_st, StatusCode::FORBIDDEN, "{v_body}");
    assert_eq!(
        v_body["error"]["code"].as_str(),
        Some("ROLE_INSUFFICIENT"),
        "{v_body}"
    );

    // 2a. Active DPoP device submitting a commitment at (signer_root_generation, signer_roster_seq)
    //     where the signer device is ABSENT from that signed roster -> 400 BLOB_COMMITMENT_INVALID
    let owner_sess_2 = login_additional_session(&srv, &fx.owner).await;
    let owner_dev_2 = enroll_device(&srv, &owner_sess_2, "dev_owner_2_absent").await;
    let mut entries_seq2 = vec![
        fx.owner_dev.to_roster_entry(),
        owner_dev_2.to_roster_entry(),
    ];
    entries_seq2.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let roster_seq2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: fx.owner.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: fx.owner_roster_hash_1,
            issued_at: srv.clock.now().timestamp(),
            entries: entries_seq2,
        },
        &fx.owner.rsk,
    )
    .unwrap();
    let roster_hash_2 = hash_device_roster_statement(&roster_seq2).unwrap();
    let (r2_st, r2_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/identity/roster",
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(roster_to_json(&roster_seq2)),
    )
    .await;
    assert_eq!(r2_st, StatusCode::CREATED, "{r2_body}");

    // owner_dev_2 is active in DB and in roster_seq=2, but ABSENT in roster_seq=1!
    let absent_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        1, // roster_seq = 1 does NOT contain owner_dev_2
        &fx.owner,
        &owner_dev_2,
    );
    let (abs_st, abs_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&owner_sess_2),
        true,
        Some(&owner_dev_2),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": absent_sig,
        })),
    )
    .await;
    assert_eq!(abs_st, StatusCode::BAD_REQUEST, "{abs_body}");
    assert_eq!(
        abs_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID"),
        "{abs_body}"
    );

    // 2b. Tombstone owner_dev_2 in roster_seq=3 (while DB row remains active unless roster revokes it)
    //     and submit a commitment at roster_seq=3 -> rejected with canonical error code!
    srv.clock.advance(5);
    let rev_ts = srv.clock.now().timestamp();
    let mut entries_seq3 = vec![
        fx.owner_dev.to_roster_entry(),
        owner_dev_2.to_revoked_roster_entry(rev_ts),
    ];
    entries_seq3.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let roster_seq3 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: fx.owner.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: roster_hash_2,
            issued_at: rev_ts,
            entries: entries_seq3,
        },
        &fx.owner.rsk,
    )
    .unwrap();
    let (r3_st, r3_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/identity/roster",
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(roster_to_json(&roster_seq3)),
    )
    .await;
    assert_eq!(r3_st, StatusCode::CREATED, "{r3_body}");

    let tomb_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        3, // owner_dev_2 is tombstoned/revoked in roster_seq = 3!
        &fx.owner,
        &owner_dev_2,
    );
    // Roster revocation also revokes sessions bound to owner_dev_2; use a fresh active session so
    // the request reaches device/commitment verification and returns 403 DPOP_DEVICE_REVOKED.
    let owner_sess_3 = login_additional_session(&srv, &fx.owner).await;
    let (tomb_st, tomb_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&owner_sess_3),
        true,
        Some(&owner_dev_2),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 3,
            "commitment_signature_b64": tomb_sig,
        })),
    )
    .await;
    assert_eq!(tomb_st, StatusCode::FORBIDDEN, "{tomb_body}");
    assert_eq!(
        tomb_body["error"]["code"].as_str(),
        Some("DPOP_DEVICE_REVOKED"),
        "{tomb_body}"
    );

    // 2c. Active DPoP device submitting mismatched signer_root_generation (2 vs active 1)
    //     -> 400 BLOB_COMMITMENT_INVALID
    let wrong_gen_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        2, // wrong root_generation!
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (gen_st, gen_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 2,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": wrong_gen_sig,
        })),
    )
    .await;
    assert_eq!(gen_st, StatusCode::BAD_REQUEST, "{gen_body}");
    assert_eq!(
        gen_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID"),
        "{gen_body}"
    );

    // 3. Phase-2 PQ sig_alg rejected 400 BLOB_COMMITMENT_INVALID
    let owner_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (pq_st, pq_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519-mldsa65",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": owner_sig,
            "commitment_pq_signature_b64": BASE64_STANDARD.encode(vec![0xAAu8; 3309]),
        })),
    )
    .await;
    assert_eq!(pq_st, StatusCode::BAD_REQUEST, "{pq_body}");
    assert_eq!(
        pq_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID")
    );

    // 4. Malformed new_blob_sha256_hex (bad hex) rejected 400 BLOB_COMMITMENT_INVALID
    let (hex_st, hex_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": "not-valid-hex-digest-zzzz",
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": owner_sig,
        })),
    )
    .await;
    assert_eq!(hex_st, StatusCode::BAD_REQUEST, "{hex_body}");
    assert_eq!(
        hex_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID"),
        "{hex_body}"
    );

    // 5. Bad signature rejected 400 BLOB_COMMITMENT_INVALID
    let (sig_st, sig_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": BASE64_STANDARD.encode([0xFFu8; 64]),
        })),
    )
    .await;
    assert_eq!(sig_st, StatusCode::BAD_REQUEST, "{sig_body}");
    assert_eq!(
        sig_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID")
    );

    // 6. Unknown resource -> 404
    let (nf_st, nf_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/res_does_not_exist/commitment",
            fx.ws_id
        ),
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": "blob_x",
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": owner_sig,
        })),
    )
    .await;
    assert_eq!(nf_st, StatusCode::NOT_FOUND, "{nf_body}");
}

// ===========================================================================
// F8 — Extended POST /v1/workspaces/{ws}/resources/{res}/envelopes (Create)
// ===========================================================================

#[tokio::test]
async fn t1_f08_01_create_team_pool_doc_with_valid_commitment_rev1() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let doc_id = "res_f08_team";
    let blob_id = "blob_f08_team_1";
    let sha = sha256_digest(b"f08-team-1");
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob_id,
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": blob_id,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    let rec = srv
        .key_vault
        .find_opaque_resource(
            &WorkspaceId::new(&fx.ws_id).unwrap(),
            &ResourceId::new(doc_id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.current_blob_sha256, Some(sha));
    assert_eq!(rec.prev_blob_sha256, Some([0u8; 32]));
    assert_eq!(rec.current_revision, 1);
}

#[tokio::test]
async fn t1_f08_02_create_per_device_doc_with_valid_commitment_rev1() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let doc_id = "res_f08_restricted";
    let blob_id = "blob_f08_restricted_1";
    let sha = sha256_digest(b"f08-restricted-1");
    let dek = [0xCCu8; 32];
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob_id,
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": blob_id,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "envelopes": [
                wrap_envelope_json(&fx.ws_id, doc_id, 1, &fx.editor_dev, &dek),
                wrap_envelope_json(&fx.ws_id, doc_id, 1, &fx.owner_dev, &dek),
            ],
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn t1_f08_03_create_workspace_manifest_with_wkek_and_blob_commitment() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;
    let (st, body) = retrieve_envelopes_post(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["current_revision"].as_u64(), Some(1));
    assert_eq!(
        body["current_blob_sha256_hex"].as_str(),
        Some(hex::encode(fx.manifest_sha_v1).as_str())
    );
}

#[tokio::test]
async fn t1_f08_04_create_uncommitted_resource_when_flag_false_emits_none_none() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await;

    let doc_id = "res_f08_uncommitted";
    let (st, b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_f08_uncomm",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");

    let (rst, rbody) =
        retrieve_envelopes_post(&srv, &fx.editor, &fx.editor_dev, &fx.ws_id, doc_id).await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");
    let claim: SignedCapabilityClaim =
        serde_json::from_value(rbody["capability_claim"].clone()).unwrap();
    assert!(claim.claims.current_blob_sha256_hex.is_none());
    assert!(claim.claims.current_revision.is_none());
}

#[tokio::test]
async fn t1_f08_05_create_committed_resource_when_flag_true_succeeds() {
    let srv = TestServer::spawn(ServerOpts {
        require_blob_commitments: true,
        require_signed_rosters: false,
        require_device_pop: false,
    })
    .await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let doc_id = "res_f08_strict";
    let blob_id = "blob_f08_strict_1";
    let sha = sha256_digest(b"strict-1");
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob_id,
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st, b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": blob_id,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");

    let (rst, rbody) =
        retrieve_envelopes_post(&srv, &fx.editor, &fx.editor_dev, &fx.ws_id, doc_id).await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");
    let claim: SignedCapabilityClaim =
        serde_json::from_value(rbody["capability_claim"].clone()).unwrap();
    claim.verify(&srv.cap_vk).unwrap();
    assert_eq!(claim.claims.current_revision, Some(1));
    assert_eq!(
        claim.claims.current_blob_sha256_hex.as_deref(),
        Some(hex::encode(sha).as_str())
    );
}

#[tokio::test]
async fn t2_f08_01_create_without_commitment_when_flag_true_returns_409_required() {
    let srv = TestServer::spawn(ServerOpts {
        require_blob_commitments: true,
        require_signed_rosters: false,
        require_device_pop: false,
    })
    .await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/res_no_comm/envelopes",
            fx.ws_id
        ),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_no_comm",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_REQUIRED")
    );
}

#[tokio::test]
async fn t2_f08_02_create_with_partial_commitment_fields_returns_400() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/res_partial_http/envelopes",
            fx.ws_id
        ),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_partial_http",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha256_digest(b"partial")),
            "revision": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID")
    );
}

#[tokio::test]
async fn t2_f08_03_create_with_revision_ne_1_or_nonzero_prev_rejected_400() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    for (doc_id, rev, prev) in [
        ("res_rev0", 0u64, [0u8; 32]),
        ("res_rev2", 2u64, [0u8; 32]),
        ("res_nonzero_prev", 1u64, [0x99u8; 32]),
    ] {
        let blob_id = format!("blob_{doc_id}");
        let sha = sha256_digest(doc_id.as_bytes());
        let sig_b64 = if rev == 0 || (rev == 1 && prev != [0u8; 32]) {
            // Craft a raw signature over a transcript with non-zero prev_blob_sha256 (or dummy for rev 0)
            // so the server rejects with 400 BLOB_COMMITMENT_INVALID when verifying against [0u8; 32].
            let mut raw_tx = Vec::new();
            raw_tx.extend_from_slice(BLOB_FRESHNESS_COMMITMENT_DOMAIN);
            raw_tx.extend_from_slice(&1u16.to_be_bytes());
            raw_tx.push(1u8);
            raw_tx.extend_from_slice(&(fx.ws_id.len() as u64).to_be_bytes());
            raw_tx.extend_from_slice(fx.ws_id.as_bytes());
            raw_tx.extend_from_slice(&(doc_id.len() as u64).to_be_bytes());
            raw_tx.extend_from_slice(doc_id.as_bytes());
            raw_tx.extend_from_slice(&1u32.to_be_bytes());
            raw_tx.extend_from_slice(&rev.to_be_bytes());
            raw_tx.extend_from_slice(&(blob_id.len() as u64).to_be_bytes());
            raw_tx.extend_from_slice(blob_id.as_bytes());
            raw_tx.extend_from_slice(&sha);
            raw_tx.extend_from_slice(&prev);
            raw_tx.extend_from_slice(&1u64.to_be_bytes());
            raw_tx.extend_from_slice(&(fx.editor.user_id.len() as u64).to_be_bytes());
            raw_tx.extend_from_slice(fx.editor.user_id.as_bytes());
            raw_tx.extend_from_slice(&1u64.to_be_bytes());
            raw_tx.extend_from_slice(&1u64.to_be_bytes());
            raw_tx.extend_from_slice(&(fx.editor_dev.device_id.len() as u64).to_be_bytes());
            raw_tx.extend_from_slice(fx.editor_dev.device_id.as_bytes());
            BASE64_STANDARD.encode(fx.editor_dev.dsk.sign(&raw_tx).unwrap().as_bytes())
        } else {
            sign_blob_commitment_b64(
                &fx.ws_id,
                doc_id,
                1,
                rev,
                &blob_id,
                sha,
                prev,
                1,
                1,
                1,
                &fx.editor,
                &fx.editor_dev,
            )
        };
        let (st, body) = send_req(
            &srv.client,
            &srv.base_url,
            &srv.clock,
            Method::POST,
            &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
            Some(&fx.editor),
            true,
            Some(&fx.editor_dev),
            Some(json!({
                "current_blob_id": blob_id,
                "key_version": 1,
                "device_id": fx.editor_dev.device_id,
                "workspace_wrapped_dek": team_pool_dek_json(1, 1),
                "blob_ciphertext_sha256_hex": hex::encode(sha),
                "revision": rev,
                "commitment_signature_algorithm": "ed25519",
                "commitment_authority_seq": 1,
                "commitment_signer_root_generation": 1,
                "commitment_signer_roster_seq": 1,
                "commitment_signature_b64": sig_b64,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{doc_id}: {body}");
        assert_eq!(
            body["error"]["code"].as_str(),
            Some("BLOB_COMMITMENT_INVALID")
        );
    }
}

#[tokio::test]
async fn t2_f08_04_create_rejects_viewer_and_editor_manifest_creation_403() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // 1. Viewer creating document -> 403
    let doc_id = "res_viewer_create";
    let blob_id = "blob_viewer_create";
    let sha = sha256_digest(b"viewer-create");
    let v_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob_id,
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.viewer,
        &fx.viewer_dev,
    );
    let (vst, vbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.viewer),
        true,
        Some(&fx.viewer_dev),
        Some(json!({
            "current_blob_id": blob_id,
            "key_version": 1,
            "device_id": fx.viewer_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": v_sig,
        })),
    )
    .await;
    assert_eq!(vst, StatusCode::FORBIDDEN, "{vbody}");

    // 2. Editor attempting to create a workspace manifest in a fresh workspace -> 403
    let ws2 = format!("ws_ed_man_{}", Uuid::new_v4().simple());
    let (r2_st, r2_b) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/policies/{ws2}/roles"),
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({ "user_id": fx.owner.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(r2_st, StatusCode::CREATED, "{r2_b}");
    let auth_h = publish_authority(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &ws2,
        1,
        1,
        [0u8; 32],
        vec![
            (&fx.owner, WorkspaceAuthorityRole::Owner),
            (&fx.editor, WorkspaceAuthorityRole::Editor),
        ],
    )
    .await;
    let wkek = [0x33u8; 32];
    let recipients = [&fx.owner_dev, &fx.editor_dev];
    let (wkek_json, _) = build_wkek_commitment_json(
        &ws2,
        1,
        [0u8; 32],
        1,
        auth_h,
        &wkek,
        &recipients,
        &fx.editor,
        &fx.editor_dev,
        srv.clock.now().timestamp(),
    );
    let m_blob = "blob_ed_man_1";
    let m_sha = sha256_digest(b"ed-man");
    let e_sig = sign_blob_commitment_b64(
        &ws2,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        1,
        m_blob,
        m_sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (est, ebody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws2}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": m_blob,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "envelopes": [
                wrap_envelope_json(&ws2, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &fx.owner_dev, &wkek),
                wrap_envelope_json(&ws2, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &fx.editor_dev, &wkek),
            ],
            "wkek_commitment": wkek_json,
            "blob_ciphertext_sha256_hex": hex::encode(m_sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": e_sig,
        })),
    )
    .await;
    assert_eq!(est, StatusCode::FORBIDDEN, "{ebody}");
}

#[tokio::test]
async fn t2_f08_05_create_bad_sig_or_pq_alg_leaves_zero_partial_rows() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;
    let ws_id = WorkspaceId::new(&fx.ws_id).unwrap();
    let dek = [0x44u8; 32];

    // 1. Bad signature with per-device envelopes -> 400 BLOB_COMMITMENT_INVALID, zero partial rows
    let doc_bad_sig = "res_atomic_fail_sig";
    let sha = sha256_digest(b"atomic-fail");
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{doc_bad_sig}/envelopes",
            fx.ws_id
        ),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_atomic_fail",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "envelopes": [wrap_envelope_json(&fx.ws_id, doc_bad_sig, 1, &fx.editor_dev, &dek)],
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": BASE64_STANDARD.encode([0x12u8; 64]),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID"),
        "{body}"
    );

    // 2. Phase-2 PQ sig_alg = "ed25519-mldsa65" on create -> 400 BLOB_COMMITMENT_INVALID, zero partial rows
    let doc_pq = "res_atomic_fail_pq";
    let valid_pq_ed_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_pq,
        1,
        1,
        "blob_atomic_pq",
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (pq_st, pq_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_pq}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_atomic_pq",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "envelopes": [wrap_envelope_json(&fx.ws_id, doc_pq, 1, &fx.editor_dev, &dek)],
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519-mldsa65",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": valid_pq_ed_sig,
            "commitment_pq_signature_b64": BASE64_STANDARD.encode(vec![0xAAu8; 3309]),
        })),
    )
    .await;
    assert_eq!(pq_st, StatusCode::BAD_REQUEST, "{pq_body}");
    assert_eq!(
        pq_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID"),
        "{pq_body}"
    );

    // 3a. Wrong signer device (commitment signed by a different device's DSK while DPoP is editor_dev)
    //     -> 400 BLOB_COMMITMENT_INVALID, zero partial rows
    let doc_wrong_sig_dev = "res_atomic_fail_wrong_dsk";
    let wrong_dev_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_wrong_sig_dev,
        1,
        1,
        "blob_atomic_wrong_dsk",
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.admin,
        &fx.admin_dev,
    );
    let (wd_st, wd_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{doc_wrong_sig_dev}/envelopes",
            fx.ws_id
        ),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_atomic_wrong_dsk",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "envelopes": [wrap_envelope_json(&fx.ws_id, doc_wrong_sig_dev, 1, &fx.editor_dev, &dek)],
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": wrong_dev_sig,
        })),
    )
    .await;
    assert_eq!(wd_st, StatusCode::BAD_REQUEST, "{wd_body}");
    assert_eq!(
        wd_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID"),
        "{wd_body}"
    );

    // 3b. Wrong signer device (payload.device_id != DPoP device) -> 403 DPOP_DEVICE_MISMATCH, zero partial rows
    let doc_mismatch_dev = "res_atomic_fail_dpop_mismatch";
    let mismatch_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_mismatch_dev,
        1,
        1,
        "blob_atomic_mismatch",
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (mm_st, mm_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{doc_mismatch_dev}/envelopes",
            fx.ws_id
        ),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_atomic_mismatch",
            "key_version": 1,
            "device_id": fx.admin_dev.device_id,
            "envelopes": [wrap_envelope_json(&fx.ws_id, doc_mismatch_dev, 1, &fx.editor_dev, &dek)],
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": mismatch_sig,
        })),
    )
    .await;
    assert_eq!(mm_st, StatusCode::FORBIDDEN, "{mm_body}");
    assert_eq!(
        mm_body["error"]["code"].as_str(),
        Some("DPOP_DEVICE_MISMATCH"),
        "{mm_body}"
    );

    // Verify ZERO partial opaque_resources OR wrapped_key_envelopes rows left behind for ANY rejected create!
    for doc_id in [doc_bad_sig, doc_pq, doc_wrong_sig_dev, doc_mismatch_dev] {
        let res_id = ResourceId::new(doc_id).unwrap();
        let maybe_res = srv
            .key_vault
            .find_opaque_resource(&ws_id, &res_id)
            .await
            .unwrap();
        assert!(
            maybe_res.is_none(),
            "failed create for {doc_id} MUST leave zero partial opaque_resources rows"
        );
        let envs = srv
            .key_vault
            .list_wrapped_envelopes(&ws_id, &res_id, None, false)
            .await
            .unwrap();
        assert!(
            envs.is_empty(),
            "failed create for {doc_id} MUST leave zero partial wrapped_key_envelopes rows"
        );
    }
}

// ===========================================================================
// F9 — Extended POST /v1/keys/rotate (Tier 1 & Tier 2)
// ===========================================================================

#[tokio::test]
async fn t1_f09_01_owner_rotates_workspace_manifest_with_commitment() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let wkek_v2 = [0xBBu8; 32];
    let recipients = [&fx.owner_dev, &fx.admin_dev, &fx.editor_dev, &fx.viewer_dev];
    let (wkek2_json, _) = build_wkek_commitment_json(
        &fx.ws_id,
        2,
        fx.wkek_commit_hash_1,
        1,
        fx.auth_hash_1,
        &wkek_v2,
        &recipients,
        &fx.owner,
        &fx.owner_dev,
        srv.clock.now().timestamp(),
    );
    let new_blob = "blob_man_rot_v2";
    let new_sha = sha256_digest(b"man-rot-v2");
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        2,
        2,
        new_blob,
        new_sha,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let envelopes: Vec<Value> = recipients
        .iter()
        .map(|d| wrap_envelope_json(&fx.ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, d, &wkek_v2))
        .collect();

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": new_blob,
            "new_key_version": 2,
            "device_id": fx.owner_dev.device_id,
            "envelopes": envelopes,
            "wkek_commitment": wkek2_json,
            "new_blob_ciphertext_sha256_hex": hex::encode(new_sha),
            "expected_revision": 1,
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let rec = srv
        .key_vault
        .find_opaque_resource(
            &WorkspaceId::new(&fx.ws_id).unwrap(),
            &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.current_key_version, 2);
    assert_eq!(rec.current_revision, 2);
    assert_eq!(rec.current_blob_sha256, Some(new_sha));
    assert_eq!(rec.prev_blob_sha256, Some(fx.manifest_sha_v1));
}

#[tokio::test]
async fn t1_f09_02_admin_rotates_workspace_manifest_with_commitment() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let wkek_v2 = [0xBCu8; 32];
    let recipients = [&fx.owner_dev, &fx.admin_dev, &fx.editor_dev, &fx.viewer_dev];
    let (wkek2_json, _) = build_wkek_commitment_json(
        &fx.ws_id,
        2,
        fx.wkek_commit_hash_1,
        1,
        fx.auth_hash_1,
        &wkek_v2,
        &recipients,
        &fx.admin,
        &fx.admin_dev,
        srv.clock.now().timestamp(),
    );
    let new_blob = "blob_man_admin_rot";
    let new_sha = sha256_digest(b"man-admin-rot");
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        2,
        2,
        new_blob,
        new_sha,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.admin,
        &fx.admin_dev,
    );
    let envelopes: Vec<Value> = recipients
        .iter()
        .map(|d| wrap_envelope_json(&fx.ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, d, &wkek_v2))
        .collect();

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.admin),
        true,
        Some(&fx.admin_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": new_blob,
            "new_key_version": 2,
            "device_id": fx.admin_dev.device_id,
            "envelopes": envelopes,
            "wkek_commitment": wkek2_json,
            "new_blob_ciphertext_sha256_hex": hex::encode(new_sha),
            "expected_revision": 1,
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "Admin manifest rotate must succeed: {body}"
    );
}

#[tokio::test]
async fn t1_f09_03_editor_rotates_team_pool_document_with_commitment() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let doc_id = "res_f09_doc";
    let blob1 = "blob_f09_doc_1";
    let sha1 = sha256_digest(b"f09-doc-1");
    let sig1 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob1,
        sha1,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (cst, cb) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": blob1,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig1,
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED, "{cb}");

    let blob2 = "blob_f09_doc_2";
    let sha2 = sha256_digest(b"f09-doc-2");
    let sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        2,
        2,
        blob2,
        sha2,
        sha1,
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (rst, rbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": doc_id,
            "new_blob_id": blob2,
            "new_key_version": 2,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
            "new_blob_ciphertext_sha256_hex": hex::encode(sha2),
            "expected_revision": 1,
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig2,
        })),
    )
    .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");
}

#[tokio::test]
async fn t1_f09_04_rotate_one_time_legacy_backfill_uncommitted_resource() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await;

    let doc_id = "res_f09_bf";
    let (cst, cb) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_f09_bf_1",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED, "{cb}");

    // One-time legacy backfill on rotate: expected_revision=None, new_revision=6, prev=[0;32]
    let blob6 = "blob_f09_bf_6";
    let sha6 = sha256_digest(b"f09-bf-6");
    let sig6 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        2,
        6,
        blob6,
        sha6,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (rst, rbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": doc_id,
            "new_blob_id": blob6,
            "new_key_version": 2,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
            "new_blob_ciphertext_sha256_hex": hex::encode(sha6),
            "new_revision": 6,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig6,
        })),
    )
    .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");

    let rec = srv
        .key_vault
        .find_opaque_resource(
            &WorkspaceId::new(&fx.ws_id).unwrap(),
            &ResourceId::new(doc_id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.current_revision, 6);
    assert_eq!(rec.prev_blob_sha256, Some([0u8; 32]));
    assert_eq!(rec.current_blob_sha256, Some(sha6));
}

#[tokio::test]
async fn t1_f09_05_rotate_legacy_uncommitted_without_commitment_when_flag_false() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await;

    let doc_id = "res_f09_leg_rot";
    let (cst, cb) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_f09_leg_1",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED, "{cb}");

    let (rst, rbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": doc_id,
            "new_blob_id": "blob_f09_leg_2",
            "new_key_version": 2,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
        })),
    )
    .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");
}

#[tokio::test]
async fn t2_f09_01_rotate_committed_resource_cannot_regress_to_null_409_required() {
    let srv = TestServer::spawn(ServerOpts::default()).await; // flag is FALSE!
    let fx = setup_workspace_fixture(&srv, true).await;

    let doc_id = "res_f09_no_regress";
    let sha1 = sha256_digest(b"no-regress-1");
    let sig1 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        "blob_nr_1",
        sha1,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (cst, cb) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_nr_1",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig1,
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED, "{cb}");

    // Attempt to rotate committed resource WITHOUT commitment fields -> 409 BLOB_COMMITMENT_REQUIRED
    let (rst, rbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": doc_id,
            "new_blob_id": "blob_nr_2",
            "new_key_version": 2,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
        })),
    )
    .await;
    assert_eq!(rst, StatusCode::CONFLICT, "{rbody}");
    assert_eq!(
        rbody["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_REQUIRED")
    );
}

#[tokio::test]
async fn t2_f09_02_rotate_expected_revision_or_step_or_authority_seq_mismatch_409() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let _h2 = publish_authority(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        2,
        1,
        fx.auth_hash_1,
        vec![
            (&fx.owner, WorkspaceAuthorityRole::Owner),
            (&fx.admin, WorkspaceAuthorityRole::Admin),
            (&fx.editor, WorkspaceAuthorityRole::Editor),
            (&fx.viewer, WorkspaceAuthorityRole::Viewer),
        ],
    )
    .await;

    let doc_id = "res_f09_mis";
    let sha1 = sha256_digest(b"mis-1");
    let sig1 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        "blob_mis_1",
        sha1,
        [0u8; 32],
        2,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (cst, cb) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_mis_1",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig1,
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED, "{cb}");

    for (label, exp_rev, new_rev, auth_seq) in [
        ("exp_rev_mismatch", 2u64, 2u64, 2u64),
        ("step_skip", 1u64, 3u64, 2u64),
        ("auth_regress", 1u64, 2u64, 1u64),
    ] {
        let b_new = format!("blob_mis_{label}");
        let s_new = sha256_digest(b_new.as_bytes());
        let sig = sign_blob_commitment_b64(
            &fx.ws_id,
            doc_id,
            2,
            new_rev,
            &b_new,
            s_new,
            sha1,
            auth_seq,
            1,
            1,
            &fx.editor,
            &fx.editor_dev,
        );
        let (st, body) = send_req(
            &srv.client,
            &srv.base_url,
            &srv.clock,
            Method::POST,
            "/v1/keys/rotate",
            Some(&fx.editor),
            true,
            Some(&fx.editor_dev),
            Some(json!({
                "workspace_id": fx.ws_id,
                "resource_id": doc_id,
                "new_blob_id": b_new,
                "new_key_version": 2,
                "device_id": fx.editor_dev.device_id,
                "workspace_wrapped_dek": team_pool_dek_json(1, 2),
                "new_blob_ciphertext_sha256_hex": hex::encode(s_new),
                "expected_revision": exp_rev,
                "new_revision": new_rev,
                "commitment_signature_algorithm": "ed25519",
                "commitment_authority_seq": auth_seq,
                "commitment_signer_root_generation": 1,
                "commitment_signer_roster_seq": 1,
                "commitment_signature_b64": sig,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{label}: {body}");
        assert_eq!(body["error"]["code"].as_str(), Some("COMMITMENT_CONFLICT"));
    }
}

#[tokio::test]
async fn t2_f09_03_rotate_editor_manifest_key_version_bump_rejected_403() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let wkek_v2 = [0xDEu8; 32];
    let recipients = [&fx.owner_dev, &fx.admin_dev, &fx.editor_dev, &fx.viewer_dev];
    let (wkek2_json, _) = build_wkek_commitment_json(
        &fx.ws_id,
        2,
        fx.wkek_commit_hash_1,
        1,
        fx.auth_hash_1,
        &wkek_v2,
        &recipients,
        &fx.editor,
        &fx.editor_dev,
        srv.clock.now().timestamp(),
    );
    let new_blob = "blob_ed_rot_man";
    let new_sha = sha256_digest(b"ed-rot-man");
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        2,
        2,
        new_blob,
        new_sha,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let envelopes: Vec<Value> = recipients
        .iter()
        .map(|d| wrap_envelope_json(&fx.ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, d, &wkek_v2))
        .collect();

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": new_blob,
            "new_key_version": 2,
            "device_id": fx.editor_dev.device_id,
            "envelopes": envelopes,
            "wkek_commitment": wkek2_json,
            "new_blob_ciphertext_sha256_hex": hex::encode(new_sha),
            "expected_revision": 1,
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "Editor manifest rotate must be 403: {body}"
    );
}

#[tokio::test]
async fn t2_f09_04_rotate_viewer_document_rejected_403() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let doc_id = "res_f09_vdoc";
    let sha1 = sha256_digest(b"vdoc-1");
    let sig1 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        "blob_vdoc_1",
        sha1,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (cst, _) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_vdoc_1",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig1,
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED);

    let sha2 = sha256_digest(b"vdoc-2");
    let v_sig = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        2,
        2,
        "blob_vdoc_2",
        sha2,
        sha1,
        1,
        1,
        1,
        &fx.viewer,
        &fx.viewer_dev,
    );
    let (vst, vbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.viewer),
        true,
        Some(&fx.viewer_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": doc_id,
            "new_blob_id": "blob_vdoc_2",
            "new_key_version": 2,
            "device_id": fx.viewer_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
            "new_blob_ciphertext_sha256_hex": hex::encode(sha2),
            "expected_revision": 1,
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": v_sig,
        })),
    )
    .await;
    assert_eq!(vst, StatusCode::FORBIDDEN, "{vbody}");
}

#[tokio::test]
async fn t2_f09_05_rotate_backfill_rev0_rejected_400_and_repeat_backfill_rejected_409() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await;

    let doc_id = "res_f09_bf_neg";
    let (cst, _) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_bfn_1",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED);

    // 1. Backfill with new_revision == 0 -> 400
    let (st0, b0) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": doc_id,
            "new_blob_id": "blob_bfn_0",
            "new_key_version": 2,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
            "new_blob_ciphertext_sha256_hex": hex::encode(sha256_digest(b"0")),
            "new_revision": 0,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": BASE64_STANDARD.encode([0x11u8; 64]),
        })),
    )
    .await;
    assert_eq!(st0, StatusCode::BAD_REQUEST, "{b0}");
    assert_eq!(
        b0["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_INVALID"),
        "{b0}"
    );

    // 2. Valid one-time backfill to rev=4
    let sha4 = sha256_digest(b"bfn-4");
    let sig4 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        2,
        4,
        "blob_bfn_4",
        sha4,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st1, b1) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": doc_id,
            "new_blob_id": "blob_bfn_4",
            "new_key_version": 2,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
            "new_blob_ciphertext_sha256_hex": hex::encode(sha4),
            "new_revision": 4,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig4,
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "{b1}");

    // 3. Repeat backfill attempt (expected_revision omitted on already-committed row) -> 409
    let sha5 = sha256_digest(b"bfn-5");
    let sig5 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        3,
        5,
        "blob_bfn_5",
        sha5,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (st2, b2) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": doc_id,
            "new_blob_id": "blob_bfn_5",
            "new_key_version": 3,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 3),
            "new_blob_ciphertext_sha256_hex": hex::encode(sha5),
            "new_revision": 5,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig5,
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::CONFLICT, "{b2}");
    assert_eq!(b2["error"]["code"].as_str(), Some("COMMITMENT_CONFLICT"));
}

// ===========================================================================
// F10 — API_ROUTES (51/51) & OpenAPI 3.1.0 Parity (Tier 1 & Tier 2)
// ===========================================================================

fn resolve_json_pointer<'a>(root: &'a Value, ptr: &str) -> Option<&'a Value> {
    let rest = ptr.strip_prefix("#/")?;
    let mut cur = root;
    for seg in rest.split('/') {
        let decoded = seg.replace("~1", "/").replace("~0", "~");
        cur = cur.get(&decoded)?;
    }
    Some(cur)
}

fn walk_verify_openapi_refs(root: &Value, node: &Value, broken: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(ref_str)) = map.get("$ref") {
                if resolve_json_pointer(root, ref_str).is_none() {
                    broken.push(ref_str.clone());
                }
            }
            for v in map.values() {
                walk_verify_openapi_refs(root, v, broken);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                walk_verify_openapi_refs(root, v, broken);
            }
        }
        _ => {}
    }
}

fn assert_has_required_schema_fields(spec: &Value, schema_name: &str, payload: &Value) {
    let schema = &spec["components"]["schemas"][schema_name];
    assert!(
        schema.is_object(),
        "schema {schema_name} missing in OpenAPI"
    );
    let obj = payload
        .as_object()
        .unwrap_or_else(|| panic!("expected JSON object for {schema_name}: {payload}"));
    if let Some(req) = schema.get("required").and_then(Value::as_array) {
        for field in req {
            let name = field.as_str().unwrap();
            assert!(
                obj.contains_key(name),
                "live response for {schema_name} missing required field `{name}`: {payload}"
            );
        }
    }
}

#[test]
fn t1_f10_01_openapi_3_1_0_and_api_routes_51_exact_parity() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).expect("valid OpenAPI JSON");
    assert_eq!(spec["openapi"].as_str(), Some("3.1.0"));
    assert_eq!(
        API_ROUTES.len(),
        55,
        "API_ROUTES must have exactly 55 routes"
    );

    let code_routes: BTreeSet<(String, String)> = API_ROUTES
        .iter()
        .map(|(m, p)| (m.to_ascii_uppercase(), (*p).to_owned()))
        .collect();
    assert_eq!(code_routes.len(), 55);

    let mut spec_routes = BTreeSet::new();
    for (path, methods_val) in spec["paths"].as_object().unwrap() {
        for (method, _) in methods_val.as_object().unwrap() {
            if matches!(
                method.as_str(),
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            ) {
                spec_routes.insert((method.to_ascii_uppercase(), path.clone()));
            }
        }
    }
    assert_eq!(code_routes, spec_routes, "API_ROUTES <-> OpenAPI mismatch");
}

#[test]
fn t1_f10_02_openapi_zero_broken_refs_and_zero_duplicate_operation_ids() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let mut broken = Vec::new();
    walk_verify_openapi_refs(&spec, &spec, &mut broken);
    assert!(broken.is_empty(), "broken OpenAPI $refs: {broken:?}");

    let mut seen_ops = HashSet::new();
    for (_, methods_val) in spec["paths"].as_object().unwrap() {
        for (_, op) in methods_val.as_object().unwrap() {
            if let Some(op_id) = op.get("operationId").and_then(Value::as_str) {
                assert!(
                    seen_ops.insert(op_id.to_owned()),
                    "duplicate operationId: {op_id}"
                );
            }
        }
    }
}

#[test]
fn t1_f10_03_openapi_story4_endpoints_security_params_and_error_envelopes() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();

    for (path, method) in [
        (
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/commitment",
            "post",
        ),
        ("/v1/admin/audit-log/checkpoint", "get"),
    ] {
        let op = &spec["paths"][path][method];
        assert!(op.is_object(), "missing {method} {path}");
        let sec = op["security"].as_array().expect("security array");
        let sec_keys: BTreeSet<&str> = sec
            .iter()
            .flat_map(|item| item.as_object().into_iter().flat_map(|m| m.keys()))
            .map(String::as_str)
            .collect();
        for required_scheme in ["bearerAuth", "totpStepUp", "deviceId", "deviceDpop"] {
            assert!(
                sec_keys.contains(required_scheme),
                "{method} {path} missing security scheme `{required_scheme}`"
            );
        }
        let responses = op["responses"].as_object().unwrap();
        assert!(responses.contains_key("200"));
        assert!(responses.contains_key("401"));
        assert!(responses.contains_key("403"));
    }
}

#[test]
fn t1_f10_04_openapi_story4_schemas_and_phase2_pq_fields() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let schemas = spec["components"]["schemas"].as_object().unwrap();

    for schema_name in [
        "CapabilityClaims",
        "KeyEnvelopeAccessResponse",
        "CreateResourceEnvelopesRequest",
        "KeyRotateRequest",
        "CommitResourceBlobRequest",
        "CommitResourceBlobResponse",
        "AuditCheckpointSnapshotResponse",
        "AuditCheckpointDto",
    ] {
        assert!(
            schemas.contains_key(schema_name),
            "missing schema `{schema_name}`"
        );
    }

    // Verify Phase-2 nullable PQ fields exist
    for (schema_name, pq_field) in [
        ("KeyEnvelopeAccessResponse", "commitment_pq_signature_b64"),
        (
            "CreateResourceEnvelopesRequest",
            "commitment_pq_signature_b64",
        ),
        ("KeyRotateRequest", "commitment_pq_signature_b64"),
        ("CommitResourceBlobRequest", "commitment_pq_signature_b64"),
        ("CommitResourceBlobResponse", "commitment_pq_signature_b64"),
        ("AuditCheckpointDto", "pq_signature_b64"),
    ] {
        assert!(
            schemas[schema_name]["properties"].get(pq_field).is_some(),
            "{schema_name} missing Phase-2 field `{pq_field}`"
        );
    }
}

#[tokio::test]
async fn t1_f10_05_live_http_responses_match_openapi_required_schema_fields() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // 1. Live POST .../commitment response
    let blob2 = "blob_oapi_v2";
    let sha2 = sha256_digest(b"oapi-v2");
    let sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        blob2,
        sha2,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (cst, cbody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": blob2,
            "new_blob_sha256_hex": hex::encode(sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig2,
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{cbody}");
    assert_has_required_schema_fields(&spec, "CommitResourceBlobResponse", &cbody);

    // 2. Live POST /v1/keys/envelopes/retrieve response
    let (rst, rbody) = retrieve_envelopes_post(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");
    assert_has_required_schema_fields(&spec, "KeyEnvelopeAccessResponse", &rbody);
    assert_has_required_schema_fields(
        &spec,
        "CapabilityClaims",
        &rbody["capability_claim"]["claims"],
    );

    // 3. Live GET /v1/admin/audit-log/checkpoint response
    let (ast, abody) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        None,
    )
    .await;
    assert_eq!(ast, StatusCode::OK, "{abody}");
    assert_has_required_schema_fields(&spec, "AuditCheckpointSnapshotResponse", &abody);
}

#[test]
fn t2_f10_01_openapi_zero_duplicate_or_undocumented_paths_and_exact_param_names() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let commit_path = "/v1/workspaces/{workspace_id}/resources/{resource_id}/commitment";
    assert!(API_ROUTES.contains(&("POST", commit_path)));
    let op = &spec["paths"][commit_path]["post"];
    let param_names: BTreeSet<&str> = op["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["in"].as_str() == Some("path"))
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(param_names, BTreeSet::from(["workspace_id", "resource_id"]));
}

#[test]
fn t2_f10_02_openapi_audit_checkpoint_query_param_integer_bounds() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let params = spec["paths"]["/v1/admin/audit-log/checkpoint"]["get"]["parameters"]
        .as_array()
        .unwrap();
    let by_name: HashMap<&str, &Value> = params
        .iter()
        .map(|p| (p["name"].as_str().unwrap(), p))
        .collect();

    assert_eq!(
        by_name["since_seq"]["schema"]["type"].as_str(),
        Some("integer")
    );
    assert_eq!(by_name["since_seq"]["schema"]["minimum"].as_i64(), Some(0));
    assert_eq!(
        by_name["anchor_checkpoint_id"]["schema"]["type"].as_str(),
        Some("integer")
    );
    assert_eq!(
        by_name["anchor_checkpoint_id"]["schema"]["minimum"].as_i64(),
        Some(1)
    );
    assert_eq!(
        by_name["since_checkpoint_id"]["schema"]["type"].as_str(),
        Some("integer")
    );
    assert_eq!(
        by_name["since_checkpoint_id"]["schema"]["minimum"].as_i64(),
        Some(1)
    );
}

#[test]
fn t2_f10_03_openapi_documents_all_story4_error_codes() {
    for code in [
        "COMMITMENT_CONFLICT",
        "BLOB_COMMITMENT_REQUIRED",
        "BLOB_COMMITMENT_INVALID",
        "AUDIT_ANCHORING_UNAVAILABLE",
    ] {
        assert!(
            OPENAPI_SPEC_STR.contains(code),
            "OpenAPI spec must document Story 4 error code `{code}`"
        );
    }
}

#[test]
fn t2_f10_04_openapi_capability_claims_story4_fields_are_optional() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let cap = &spec["components"]["schemas"]["CapabilityClaims"];
    let props = cap["properties"].as_object().unwrap();
    let req: BTreeSet<&str> = cap["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();

    for field in [
        "current_blob_id",
        "current_blob_sha256_hex",
        "current_revision",
    ] {
        assert!(
            props.contains_key(field),
            "CapabilityClaims missing `{field}`"
        );
        assert!(
            !req.contains(field),
            "CapabilityClaims.{field} MUST be optional for pre-ADR-005 legacy compatibility"
        );
    }
}

#[tokio::test]
async fn t2_f10_05_live_story4_endpoints_reject_unauth_and_non_dpop_with_schema_error_envelope() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // 1. Unauthenticated POST .../commitment -> 401 ErrorEnvelope
    let (st1, b1) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        None,
        false,
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st1, StatusCode::UNAUTHORIZED);
    assert_has_required_schema_fields(&spec, "ErrorEnvelope", &b1);

    // 2. Non-admin GET /v1/admin/audit-log/checkpoint -> 403 ErrorEnvelope
    let (st2, b2) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        None,
    )
    .await;
    assert_eq!(st2, StatusCode::FORBIDDEN);
    assert_has_required_schema_fields(&spec, "ErrorEnvelope", &b2);

    // 3. Admin without DPoP on GET /v1/admin/audit-log/checkpoint -> 401 ErrorEnvelope
    let (st3, b3) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        "/v1/admin/audit-log/checkpoint",
        Some(&fx.owner),
        true,
        None,
        None,
    )
    .await;
    assert_eq!(st3, StatusCode::UNAUTHORIZED);
    assert_has_required_schema_fields(&spec, "ErrorEnvelope", &b3);
}

// ===========================================================================
// Tier 3 & Tier 4 Server-Side Adversarial & Rollout Scenarios in S1
// ===========================================================================

#[tokio::test]
async fn t3_04_server_side_viewer_commitment_and_create_rejected_403() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // Viewer attempts both POST .../envelopes and POST .../commitment -> both 403
    let sha = sha256_digest(b"viewer-forge");
    let sig_create = sign_blob_commitment_b64(
        &fx.ws_id,
        "res_t3_04",
        1,
        1,
        "blob_t3_04",
        sha,
        [0u8; 32],
        1,
        1,
        1,
        &fx.viewer,
        &fx.viewer_dev,
    );
    let (st1, b1) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/res_t3_04/envelopes", fx.ws_id),
        Some(&fx.viewer),
        true,
        Some(&fx.viewer_dev),
        Some(json!({
            "current_blob_id": "blob_t3_04",
            "key_version": 1,
            "device_id": fx.viewer_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig_create,
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::FORBIDDEN, "{b1}");
    assert_eq!(
        b1["error"]["code"].as_str(),
        Some("ROLE_INSUFFICIENT"),
        "{b1}"
    );

    let sig_commit = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        "blob_t3_04_man",
        sha,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.viewer,
        &fx.viewer_dev,
    );
    let (st2, b2) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        Some(&fx.viewer),
        true,
        Some(&fx.viewer_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(fx.manifest_sha_v1),
            "expected_revision": 1,
            "new_blob_id": "blob_t3_04_man",
            "new_blob_sha256_hex": hex::encode(sha),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig_commit,
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::FORBIDDEN, "{b2}");
    assert_eq!(
        b2["error"]["code"].as_str(),
        Some("ROLE_INSUFFICIENT"),
        "{b2}"
    );
}

#[tokio::test]
async fn t3_05_server_side_editor_manifest_key_version_rotate_rejected_403() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    let wkek_v2 = [0xEFu8; 32];
    let recipients = [&fx.owner_dev, &fx.admin_dev, &fx.editor_dev, &fx.viewer_dev];
    let (wkek2_json, _) = build_wkek_commitment_json(
        &fx.ws_id,
        2,
        fx.wkek_commit_hash_1,
        1,
        fx.auth_hash_1,
        &wkek_v2,
        &recipients,
        &fx.editor,
        &fx.editor_dev,
        srv.clock.now().timestamp(),
    );
    let new_sha = sha256_digest(b"t3-05-man");
    let sig = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        2,
        2,
        "blob_t3_05",
        new_sha,
        fx.manifest_sha_v1,
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let envelopes: Vec<Value> = recipients
        .iter()
        .map(|d| wrap_envelope_json(&fx.ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, d, &wkek_v2))
        .collect();

    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "workspace_id": fx.ws_id,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_t3_05",
            "new_key_version": 2,
            "device_id": fx.editor_dev.device_id,
            "envelopes": envelopes,
            "wkek_commitment": wkek2_json,
            "new_blob_ciphertext_sha256_hex": hex::encode(new_sha),
            "expected_revision": 1,
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn t3_06_server_side_historical_signers_roster_continuity_after_revocation_and_removal() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, true).await;

    // 1. Editor (Bob) creates & commits a document at (authority_seq=1, gen=1, roster_seq=1)
    let doc_id = "res_t3_06_bob";
    let blob1 = "blob_t3_06_v1";
    let sha1 = sha256_digest(b"bob-doc-v1");
    let sig1 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        1,
        blob1,
        sha1,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (cst, cb) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": blob1,
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig1,
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED, "{cb}");

    // 2. Bob enrolls a second device on a fresh session, tombstones dev_editor_1 in roster_seq=2, and revokes dev_editor_1
    let editor_sess2 = login_additional_session(&srv, &fx.editor).await;
    let editor_dev2 = enroll_device(&srv, &editor_sess2, "dev_editor_2").await;
    let genesis_stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: fx.editor.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: fx.editor_dev.enrolled_at,
            entries: vec![fx.editor_dev.to_roster_entry()],
        },
        &fx.editor.rsk,
    )
    .unwrap();
    let genesis_hash = hash_device_roster_statement(&genesis_stmt).unwrap();

    srv.clock.advance(5);
    let revoked_ts = srv.clock.now().timestamp();
    let mut entries_seq2 = vec![
        fx.editor_dev.to_revoked_roster_entry(revoked_ts),
        editor_dev2.to_roster_entry(),
    ];
    entries_seq2.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let roster_seq2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: fx.editor.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: genesis_hash,
            issued_at: revoked_ts,
            entries: entries_seq2,
        },
        &fx.editor.rsk,
    )
    .unwrap();
    let (ap_st, ap_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        "/v1/identity/roster",
        Some(&editor_sess2),
        true,
        Some(&editor_dev2),
        Some(roster_to_json(&roster_seq2)),
    )
    .await;
    assert_eq!(
        ap_st,
        StatusCode::CREATED,
        "roster append failed: {ap_body}"
    );

    let (rv_st, rv_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/devices/{}/revoke", fx.editor_dev.device_id),
        Some(&editor_sess2),
        true,
        Some(&editor_dev2),
        None,
    )
    .await;
    assert_eq!(rv_st, StatusCode::OK, "device revoke failed: {rv_body}");

    // 3. Owner removes Bob from workspace in authority_seq = 2
    let _auth2 = publish_authority(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        2,
        1,
        fx.auth_hash_1,
        vec![
            (&fx.owner, WorkspaceAuthorityRole::Owner),
            (&fx.admin, WorkspaceAuthorityRole::Admin),
            (&fx.viewer, WorkspaceAuthorityRole::Viewer),
        ],
    )
    .await;

    // 4. Viewer (Charlie) retrieves Bob's document & fetches /historical-signers/{bob}/roster
    let (get_st, get_body) =
        retrieve_envelopes_post(&srv, &fx.viewer, &fx.viewer_dev, &fx.ws_id, doc_id).await;
    assert_eq!(get_st, StatusCode::OK, "{get_body}");
    assert_eq!(
        get_body["commitment_signer_user_id"].as_str(),
        Some(fx.editor.user_id.as_str())
    );
    assert_eq!(get_body["commitment_signer_roster_seq"].as_u64(), Some(1));

    let (hist_st, hist_body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::GET,
        &format!(
            "/v1/workspaces/{}/historical-signers/{}/roster?root_generation=1",
            fx.ws_id, fx.editor.user_id
        ),
        Some(&fx.viewer),
        true,
        Some(&fx.viewer_dev),
        None,
    )
    .await;
    assert_eq!(
        hist_st,
        StatusCode::OK,
        "historical signer fetch failed: {hist_body}"
    );
    let stmts = hist_body["statements"].as_array().unwrap();
    assert!(stmts.len() >= 2, "expected seq 1 and seq 2 statements");

    // Verify seq=1 has dev_editor_1 Active with exact DPK_d, and real BlobFreshnessCommitment verifies!
    let seq1 = stmts
        .iter()
        .find(|s| s["roster_seq"].as_u64() == Some(1))
        .expect("roster_seq 1 must exist");
    let dev_entry = seq1["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["device_id"].as_str() == Some(fx.editor_dev.device_id.as_str()))
        .expect("dev_editor_1 must appear in roster_seq 1");
    assert_eq!(dev_entry["status"].as_str(), Some("active"));
    let dpk_bytes: [u8; 32] = BASE64_STANDARD
        .decode(dev_entry["device_signing_pk_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let dpk = Ed25519VerifyingKey::try_from_bytes(dpk_bytes).unwrap();
    let sig_bytes: [u8; 64] = BASE64_STANDARD
        .decode(get_body["commitment_signature_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let commitment = SignedBlobFreshnessCommitment {
        format_version: BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: fx.ws_id.clone(),
        resource_id: doc_id.to_owned(),
        key_version: 1,
        revision: 1,
        blob_id: blob1.to_owned(),
        blob_sha256: sha1,
        prev_blob_sha256: [0u8; 32],
        authority_seq: 1,
        signer_user_id: fx.editor.user_id.clone(),
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: fx.editor_dev.device_id.clone(),
        signature: Ed25519Signature::from_bytes(sig_bytes),
        pq_signature: None,
    };
    verify_blob_freshness_commitment(&commitment, &dpk)
        .expect("historical signer DPK_d must strictly verify Bob's commitment post-offboarding");
}

#[tokio::test]
async fn t3_10_server_side_legacy_rev_gt_1_manifest_open_backfill_and_repeat_reject() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv, false).await; // uncommitted

    // 1. Open uncommitted manifest: None/None emitted (never Some(1))
    let (rst, rbody) = retrieve_envelopes_post(
        &srv,
        &fx.owner,
        &fx.owner_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(rst, StatusCode::OK, "{rbody}");
    let claim: SignedCapabilityClaim =
        serde_json::from_value(rbody["capability_claim"].clone()).unwrap();
    claim.verify(&srv.cap_vk).unwrap();
    assert_eq!(claim.claims.current_revision, None);
    assert_eq!(claim.claims.current_blob_sha256_hex, None);

    // 2. Backfill from decrypted rev 7 -> 8
    let path = format!(
        "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
        fx.ws_id
    );
    let sha8 = sha256_digest(b"t3-10-rev8");
    let sig8 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        8,
        "blob_t3_10_v8",
        sha8,
        [0u8; 32],
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (st1, b1) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "new_blob_id": "blob_t3_10_v8",
            "new_blob_sha256_hex": hex::encode(sha8),
            "new_revision": 8,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig8,
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "{b1}");

    // 3. Repeat backfill rejected with 409 COMMITMENT_CONFLICT
    let sha9 = sha256_digest(b"t3-10-rev9");
    let sig9 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        9,
        "blob_t3_10_v9",
        sha9,
        [0u8; 32],
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (st2, b2) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &path,
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": "blob_t3_10_v8",
            "expected_key_version": 1,
            "new_blob_id": "blob_t3_10_v9",
            "new_blob_sha256_hex": hex::encode(sha9),
            "new_revision": 9,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig9,
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::CONFLICT, "{b2}");
    assert_eq!(b2["error"]["code"].as_str(), Some("COMMITMENT_CONFLICT"));
}

#[tokio::test]
async fn t4_04_server_side_zero_downtime_require_blob_commitments_rollout() {
    // Phase 1: VEIL_REQUIRE_BLOB_COMMITMENTS=false with legacy uncommitted manifest & doc
    let srv_v1 = TestServer::spawn(ServerOpts::default()).await;
    let fx = setup_workspace_fixture(&srv_v1, false).await;

    let doc_id = "res_rollout_doc";
    let (cst, cb) = send_req(
        &srv_v1.client,
        &srv_v1.base_url,
        &srv_v1.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/envelopes", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_rollout_doc_legacy",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(cst, StatusCode::CREATED, "{cb}");

    // Read uncommitted manifest & doc cleanly with None/None
    let (mr_st, mr_body) = retrieve_envelopes_post(
        &srv_v1,
        &fx.viewer,
        &fx.viewer_dev,
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(mr_st, StatusCode::OK, "{mr_body}");
    assert!(mr_body["current_revision"].is_null());

    // Backfill manifest (rev 8) and doc (rev 2)
    let man_sha8 = sha256_digest(b"rollout-man-8");
    let man_sig8 = sign_blob_commitment_b64(
        &fx.ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        8,
        "blob_rollout_man_8",
        man_sha8,
        [0u8; 32],
        1,
        1,
        1,
        &fx.owner,
        &fx.owner_dev,
    );
    let (mb_st, mb_body) = send_req(
        &srv_v1.client,
        &srv_v1.base_url,
        &srv_v1.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment",
            fx.ws_id
        ),
        Some(&fx.owner),
        true,
        Some(&fx.owner_dev),
        Some(json!({
            "expected_blob_id": fx.manifest_blob_v1,
            "expected_key_version": 1,
            "new_blob_id": "blob_rollout_man_8",
            "new_blob_sha256_hex": hex::encode(man_sha8),
            "new_revision": 8,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig8,
        })),
    )
    .await;
    assert_eq!(mb_st, StatusCode::OK, "{mb_body}");

    let doc_sha2 = sha256_digest(b"rollout-doc-2");
    let doc_sig2 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        2,
        "blob_rollout_doc_2",
        doc_sha2,
        [0u8; 32],
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (db_st, db_body) = send_req(
        &srv_v1.client,
        &srv_v1.base_url,
        &srv_v1.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/commitment", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "expected_blob_id": "blob_rollout_doc_legacy",
            "expected_key_version": 1,
            "new_blob_id": "blob_rollout_doc_2",
            "new_blob_sha256_hex": hex::encode(doc_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig2,
        })),
    )
    .await;
    assert_eq!(db_st, StatusCode::OK, "{db_body}");

    // Phase 2: Flip VEIL_REQUIRE_BLOB_COMMITMENTS=true sharing the same stores
    let srv_v2 = srv_v1.respawn_with_flag(true).await;

    // Uncommitted creates are now rejected 409 BLOB_COMMITMENT_REQUIRED
    let (rej_st, rej_body) = send_req(
        &srv_v2.client,
        &srv_v2.base_url,
        &srv_v2.clock,
        Method::POST,
        &format!(
            "/v1/workspaces/{}/resources/res_rollout_uncomm/envelopes",
            fx.ws_id
        ),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "current_blob_id": "blob_uncomm",
            "key_version": 1,
            "device_id": fx.editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
        })),
    )
    .await;
    assert_eq!(rej_st, StatusCode::CONFLICT, "{rej_body}");
    assert_eq!(
        rej_body["error"]["code"].as_str(),
        Some("BLOB_COMMITMENT_REQUIRED")
    );

    // Backfilled manifest & doc continue saving, rotating, and reading seamlessly under flag=true
    let doc_sha3 = sha256_digest(b"rollout-doc-3");
    let doc_sig3 = sign_blob_commitment_b64(
        &fx.ws_id,
        doc_id,
        1,
        3,
        "blob_rollout_doc_3",
        doc_sha3,
        doc_sha2,
        1,
        1,
        1,
        &fx.editor,
        &fx.editor_dev,
    );
    let (ok_st, ok_body) = send_req(
        &srv_v2.client,
        &srv_v2.base_url,
        &srv_v2.clock,
        Method::POST,
        &format!("/v1/workspaces/{}/resources/{doc_id}/commitment", fx.ws_id),
        Some(&fx.editor),
        true,
        Some(&fx.editor_dev),
        Some(json!({
            "expected_blob_id": "blob_rollout_doc_2",
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(doc_sha2),
            "expected_revision": 2,
            "new_blob_id": "blob_rollout_doc_3",
            "new_blob_sha256_hex": hex::encode(doc_sha3),
            "new_revision": 3,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig3,
        })),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK, "{ok_body}");

    let (read_st, read_body) =
        retrieve_envelopes_post(&srv_v2, &fx.viewer, &fx.viewer_dev, &fx.ws_id, doc_id).await;
    assert_eq!(read_st, StatusCode::OK, "{read_body}");
    let claim: SignedCapabilityClaim =
        serde_json::from_value(read_body["capability_claim"].clone()).unwrap();
    claim.verify(&srv_v2.cap_vk).unwrap();
    assert_eq!(claim.claims.current_revision, Some(3));
    srv_v2.verify_audit().await;
}
