//! ADR-005 Story 4 (M2) Integration & Live-PostgreSQL Verification Suite:
//! - Migration `0013_blob_commitments_and_audit_checkpoints.sql` idempotency & CHECK/FK constraints
//! - Pre-ADR-005 legacy row emission invariant (`current_blob_sha256_hex = None`, `current_revision = None`)
//! - Atomic `POST /v1/workspaces/{ws}/resources/{res}/commitment` CAS (docs & manifests, normal & one-time backfill)
//! - Extended `POST .../envelopes` (create) and `POST /v1/keys/rotate` (team-pool & per-device)
//! - `VEIL_REQUIRE_BLOB_COMMITMENTS` flag & one-way commitment ratchet
//! - Role enforcement (`Editor`/`Admin`/`Owner` write-capable; `Viewer` strictly rejected; `Owner`/`Admin` on manifest rotate)
//! - `OpenAPI` 3.1.0 51-route parity
//! - Live-PG concurrent CAS + rotate + revoke + authority stress test (0 `40P01` deadlocks)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor as _, PgPool};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_core::crypto::{
    CipherSuite, DeviceRosterEntry, DeviceRosterStatement, Ed25519SigningKey, EnvelopeScope,
    HybridClientKeyPair, KeyWrapAlgorithm, MemoryLockPolicy, RosterDeviceStatus,
    RosterKemAlgorithm, SecretBuffer, SigningAlgorithm, UnsignedBlobFreshnessCommitment,
    UnsignedDeviceRosterStatement, UnsignedWkekEpochCommitment,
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
use veil_core::storage::BlobId;
use veil_core::{DeviceId, ResourceId, UserId, WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId};
use veil_server::keys::{BlobCommitmentSubmission, CommitResourceBlobInput, WkekEpochStatus};
use veil_server::{
    API_ROUTES, AbacCondition, AbacEffect, AbacRule, AccountStatus, AppState, Argon2Config,
    AuditStore as _, BOOTSTRAP_TOKEN_HEADER, Clock, DEVICE_ID_HEADER, DPOP_HEADER,
    ExchangeSessionManager, IdentityStore, InMemoryAuditStore, InMemoryDpopNonceStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore,
    OpaqueResourceRecord, PolicyAction, PolicyStore as _, PostgresAuditStore,
    PostgresDpopNonceStore, PostgresExchangeSessionStore, PostgresIdentityStore,
    PostgresKeyVaultStore, PostgresPolicyStore, STEP_UP_HEADER, ServerConfig, ServerError,
    SignedCapabilityClaim, WorkspaceWrappedDekRecord, WrappedEnvelopeStatus,
    WrappedKeyEnvelopeRecord, build_router, verify_audit_chain,
};

const OPENAPI_SPEC_STR: &str = include_str!("../../../docs/openapi/veil-server-v1.json");
const MIGRATION_0013_STR: &str =
    include_str!("../migrations/0013_blob_commitments_and_audit_checkpoints.sql");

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
        let bootstrap_token = "m2_bootstrap_secret_token_0123456789".to_owned();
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
            bootstrap_token,
            handle,
        }
    }

    async fn verify_audit(&self) {
        let entries = self.audit.list_audit_entries(None).await.unwrap();
        assert_ne!(entries.len(), 0);
        verify_audit_chain(&entries).expect("audit chain must remain valid");
    }
}

struct Actor {
    user_id: String,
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
    client: &Client,
    base_url: &str,
    clock: &ManualClock,
    bootstrap_token: &str,
    username: &str,
    password: &str,
    is_admin: bool,
) -> Actor {
    if is_admin {
        let resp = client
            .post(format!("{base_url}/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, bootstrap_token)
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    } else {
        let resp = client
            .post(format!("{base_url}/v1/auth/register"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    let login_resp = client
        .post(format!("{base_url}/v1/auth/login"))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json: Value = login_resp.json().await.unwrap();
    let user_id = login_json["user_id"].as_str().unwrap().to_owned();
    let access_token = login_json["access_token"].as_str().unwrap().to_owned();

    let enroll_resp = client
        .post(format!("{base_url}/v1/auth/totp/enroll"))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "current_password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_resp.status(), StatusCode::OK);
    let enroll_json: Value = enroll_resp.json().await.unwrap();
    let secret = enroll_json["secret_base32"].as_str().unwrap().to_owned();

    let code = totp_code_at(&secret, u64::try_from(clock.now().timestamp()).unwrap());
    let confirm_resp = client
        .post(format!("{base_url}/v1/auth/totp/confirm"))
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
        access_token,
        step_up_token,
        rsk,
    }
}

async fn enroll_device(
    client: &Client,
    base_url: &str,
    clock: &ManualClock,
    actor: &Actor,
    device_id: &str,
) -> DeviceBundle {
    let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let dpk_bytes = *dsk.verifying_key().unwrap().as_bytes();
    let x25519_pk = *kem.public_key().x25519.as_bytes();
    let mlkem_pk = kem.public_key().ml_kem_768.as_bytes();
    let now_ts = clock.now().timestamp();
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
    client: &Client,
    base_url: &str,
    clock: &ManualClock,
    actor: &Actor,
    device: &DeviceBundle,
) {
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: actor.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: clock.now().timestamp(),
            entries: vec![device.to_roster_entry()],
        },
        &actor.rsk,
    )
    .unwrap();
    let _ = hash_device_roster_statement(&stmt).unwrap();

    let (status, body) = send_req(
        client,
        base_url,
        clock,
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
    client: &Client,
    base_url: &str,
    clock: &ManualClock,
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
            issued_at: clock.now().timestamp(),
            members: member_list,
        },
        &signer.rsk,
    )
    .unwrap();
    let stmt_hash = hash_workspace_authority_statement(&stmt).unwrap();

    let (status, body) = send_req(
        client,
        base_url,
        clock,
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
    signer: &Actor,
    signer_dev: &DeviceBundle,
) -> String {
    let commitment_out = sign_blob_freshness_commitment(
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
    BASE64_STANDARD.encode(commitment_out.signature.as_bytes())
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

async fn retrieve_envelopes(
    client: &Client,
    base_url: &str,
    clock: &ManualClock,
    actor: &Actor,
    device: &DeviceBundle,
    ws_id: &str,
    res_id: &str,
) -> (StatusCode, Value) {
    let (sess_status, sess_body) = send_req(
        client,
        base_url,
        clock,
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
        client,
        base_url,
        clock,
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn m2_create_commit_rotate_and_retrieve_document_and_manifest_end_to_end() {
    let server = TestServer::spawn(ServerOpts::default()).await;
    let owner = provision_actor(
        &server.client,
        &server.base_url,
        &server.clock,
        &server.bootstrap_token,
        "owner@m2.test",
        "OwnerPass!12345",
        true,
    )
    .await;
    let editor = provision_actor(
        &server.client,
        &server.base_url,
        &server.clock,
        &server.bootstrap_token,
        "editor@m2.test",
        "EditorPass!12345",
        false,
    )
    .await;
    let viewer = provision_actor(
        &server.client,
        &server.base_url,
        &server.clock,
        &server.bootstrap_token,
        "viewer@m2.test",
        "ViewerPass!12345",
        false,
    )
    .await;

    let owner_dev = enroll_device(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        "dev_owner_1",
    )
    .await;
    let editor_dev = enroll_device(
        &server.client,
        &server.base_url,
        &server.clock,
        &editor,
        "dev_editor_1",
    )
    .await;
    let viewer_dev = enroll_device(
        &server.client,
        &server.base_url,
        &server.clock,
        &viewer,
        "dev_viewer_1",
    )
    .await;

    register_root_and_genesis_roster(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
    )
    .await;
    register_root_and_genesis_roster(
        &server.client,
        &server.base_url,
        &server.clock,
        &editor,
        &editor_dev,
    )
    .await;
    register_root_and_genesis_roster(
        &server.client,
        &server.base_url,
        &server.clock,
        &viewer,
        &viewer_dev,
    )
    .await;

    let ws_id = "ws_m2_e2e";
    let auth1_hash = publish_authority(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        1,
        1,
        [0u8; 32],
        vec![(&owner, WorkspaceAuthorityRole::Owner)],
    )
    .await;
    let auth2_hash = publish_authority(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        2,
        1,
        auth1_hash,
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&editor, WorkspaceAuthorityRole::Editor),
            (&viewer, WorkspaceAuthorityRole::Viewer),
        ],
    )
    .await;

    // 1. Create workspace manifest with BOTH WKEK commitment and BlobFreshnessCommitment (rev 1).
    let wkek_v1 = [0x42u8; 32];
    let man_blob1 = "blob_manifest_rev1";
    let man_sha1 = sha256_digest(b"manifest-ciphertext-rev1");
    let (wkek_comm1, wkek_comm1_hash) = build_wkek_commitment_json(
        ws_id,
        1,
        [0u8; 32],
        2,
        auth2_hash,
        &wkek_v1,
        &[&owner_dev, &editor_dev, &viewer_dev],
        &owner,
        &owner_dev,
        server.clock.now().timestamp(),
    );
    let man_sig1 = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        1,
        man_blob1,
        man_sha1,
        [0u8; 32],
        2,
        &owner,
        &owner_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": man_blob1,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &owner_dev, &wkek_v1),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &editor_dev, &wkek_v1),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &viewer_dev, &wkek_v1),
            ],
            "wkek_commitment": wkek_comm1,
            "blob_ciphertext_sha256_hex": hex::encode(man_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "manifest create failed: {body}");
    assert_eq!(body["current_revision"], 1);
    assert_eq!(body["current_blob_sha256_hex"], hex::encode(man_sha1));
    assert_eq!(body["prev_blob_sha256_hex"], hex::encode([0u8; 32]));
    assert_eq!(body["commitment_signer_user_id"], owner.user_id);

    // Verify signed CapabilityClaims & KeyEnvelopeAccessResponse on retrieval!
    let cap_pk_resp: Value = server
        .client
        .get(format!("{}/v1/keys/capability-public-key", server.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cap_pk_b64 = cap_pk_resp["public_key_b64"].as_str().unwrap();

    let (ret_st, ret_body) = retrieve_envelopes(
        &server.client,
        &server.base_url,
        &server.clock,
        &editor,
        &editor_dev,
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(ret_st, StatusCode::OK, "retrieve failed: {ret_body}");
    assert_eq!(ret_body["current_revision"], 1);
    assert_eq!(ret_body["current_blob_sha256_hex"], hex::encode(man_sha1));
    assert_eq!(ret_body["prev_blob_sha256_hex"], hex::encode([0u8; 32]));
    assert_eq!(ret_body["commitment_authority_seq"], 2);
    let signed_claim: SignedCapabilityClaim =
        serde_json::from_value(ret_body["capability_claim"].clone()).unwrap();
    signed_claim
        .verify_with_public_key_b64(cap_pk_b64)
        .expect("signed capability claim with freshness fields must verify offline");
    assert_eq!(
        signed_claim.claims.current_blob_id.as_deref(),
        Some(man_blob1)
    );
    assert_eq!(
        signed_claim.claims.current_blob_sha256_hex.as_deref(),
        Some(hex::encode(man_sha1).as_str())
    );
    assert_eq!(signed_claim.claims.current_revision, Some(1));

    // 2. Editor performs same-key manifest CAS commit (rev 1 -> 2)!
    let man_blob2 = "blob_manifest_rev2";
    let man_sha2 = sha256_digest(b"manifest-ciphertext-rev2");
    let man_sig2 = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        man_blob2,
        man_sha2,
        man_sha1,
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(man_sha1),
            "expected_revision": 1,
            "new_blob_id": man_blob2,
            "new_blob_sha256_hex": hex::encode(man_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig2,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "editor manifest CAS failed: {body}");
    assert_eq!(body["current_blob_id"], man_blob2);
    assert_eq!(body["current_revision"], 2);
    assert_eq!(body["prev_blob_sha256_hex"], hex::encode(man_sha1));
    assert_eq!(body["commitment_signer_user_id"], editor.user_id);

    // 3. Editor creates team-pool doc (rev 1), updates via CAS (rev 1 -> 2), and lazy-rotates (kv 1 -> 2, rev 2 -> 3)!
    let doc_id = "res_doc_m2_team";
    let doc_blob1 = "blob_doc_rev1";
    let doc_sha1 = sha256_digest(b"doc-ciphertext-rev1");
    let doc_sig1 = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        1,
        1,
        doc_blob1,
        doc_sha1,
        [0u8; 32],
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/envelopes"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "current_blob_id": doc_blob1,
            "key_version": 1,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(doc_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "doc create failed: {body}");
    assert_eq!(body["current_revision"], 1);

    let doc_blob2 = "blob_doc_rev2";
    let doc_sha2 = sha256_digest(b"doc-ciphertext-rev2");
    let doc_sig2 = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        1,
        2,
        doc_blob2,
        doc_sha2,
        doc_sha1,
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": doc_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(doc_sha1),
            "expected_revision": 1,
            "new_blob_id": doc_blob2,
            "new_blob_sha256_hex": hex::encode(doc_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig2,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "doc CAS failed: {body}");
    assert_eq!(body["current_revision"], 2);

    // Editor lazy team-pool rotation (kv 1 -> 2, rev 2 -> 3)
    let doc_blob3 = "blob_doc_rev3_kv2";
    let doc_sha3 = sha256_digest(b"doc-ciphertext-rev3");
    let doc_sig3 = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        2,
        3,
        doc_blob3,
        doc_sha3,
        doc_sha2,
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "workspace_id": ws_id,
            "resource_id": doc_id,
            "new_blob_id": doc_blob3,
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
            "new_blob_ciphertext_sha256_hex": hex::encode(doc_sha3),
            "expected_revision": 2,
            "new_revision": 3,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig3,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "editor lazy rotate failed: {body}");
    assert_eq!(body["current_key_version"], 2);
    assert_eq!(body["current_revision"], 3);
    assert_eq!(body["prev_blob_sha256_hex"], hex::encode(doc_sha2));

    // 4. Owner rotates workspace manifest WKEK (kv 1 -> 2, rev 2 -> 3)!
    let wkek_v2 = [0x99u8; 32];
    let man_blob3 = "blob_manifest_rev3_kv2";
    let man_sha3 = sha256_digest(b"manifest-ciphertext-rev3");
    let (wkek_comm2, _) = build_wkek_commitment_json(
        ws_id,
        2,
        wkek_comm1_hash,
        2,
        auth2_hash,
        &wkek_v2,
        &[&owner_dev, &editor_dev, &viewer_dev],
        &owner,
        &owner_dev,
        server.clock.now().timestamp(),
    );
    let man_sig3 = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        2,
        3,
        man_blob3,
        man_sha3,
        man_sha2,
        2,
        &owner,
        &owner_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "workspace_id": ws_id,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": man_blob3,
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, &owner_dev, &wkek_v2),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, &editor_dev, &wkek_v2),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 2, &viewer_dev, &wkek_v2),
            ],
            "wkek_commitment": wkek_comm2,
            "new_blob_ciphertext_sha256_hex": hex::encode(man_sha3),
            "expected_revision": 2,
            "new_revision": 3,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig3,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "manifest rotate failed: {body}");
    assert_eq!(body["current_key_version"], 2);
    assert_eq!(body["current_revision"], 3);
    assert_eq!(body["prev_blob_sha256_hex"], hex::encode(man_sha2));

    server.verify_audit().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn m2_pre_adr005_legacy_row_emission_invariant_and_one_time_backfill() {
    let server = TestServer::spawn(ServerOpts::default()).await;
    let owner = provision_actor(
        &server.client,
        &server.base_url,
        &server.clock,
        &server.bootstrap_token,
        "owner@legacy.test",
        "OwnerPass!12345",
        true,
    )
    .await;
    let owner_dev = enroll_device(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        "dev_owner_leg",
    )
    .await;
    register_root_and_genesis_roster(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
    )
    .await;

    let ws_id = "ws_m2_legacy";
    // Pre-ADR-005 legacy workspace: assign Owner role via legacy policy route, create uncommitted
    // legacy manifest (kv=1), then upgrade workspace to signed authority (genesis_wk_version=2)!
    let (role_st, role_body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/policies/{ws_id}/roles"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({ "user_id": owner.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(
        role_st,
        StatusCode::CREATED,
        "legacy role grant: {role_body}"
    );

    // Create uncommitted pre-ADR-005 legacy manifest (current_blob_sha256 = None, DB current_revision = 1)
    let wkek_v1 = [0x12u8; 32];
    let leg_blob = "blob_legacy_manifest_v1";
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": leg_blob,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &owner_dev, &wkek_v1),
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "legacy create failed: {body}");
    assert!(body.get("current_blob_sha256_hex").is_none());
    assert!(body.get("current_revision").is_none());

    // Now publish genesis WorkspaceAuthorityStatement[1] (genesis_wk_version = 2) for this legacy workspace!
    let _auth_hash = publish_authority(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        1,
        2,
        [0u8; 32],
        vec![(&owner, WorkspaceAuthorityRole::Owner)],
    )
    .await;

    // CRITICAL ADR-005 §3.5.1 Legacy Row Emission Invariant:
    // Retrieval MUST emit current_blob_sha256_hex = None AND current_revision = None (NEVER Some(1)!).
    let (ret_st, ret_body) = retrieve_envelopes(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(ret_st, StatusCode::OK, "legacy retrieve failed: {ret_body}");
    assert!(ret_body.get("current_blob_sha256_hex").is_none());
    assert!(ret_body.get("current_revision").is_none());
    let claim_json = &ret_body["capability_claim"]["claims"];
    assert_eq!(claim_json["current_blob_id"], leg_blob);
    assert!(
        claim_json.get("current_blob_sha256_hex").is_none(),
        "legacy claim MUST omit current_blob_sha256_hex"
    );
    assert!(
        claim_json.get("current_revision").is_none(),
        "legacy claim MUST omit current_revision (never default 1!)"
    );

    // Passing expected_revision: Some(1) on legacy backfill MUST fail with 409 COMMITMENT_CONFLICT.
    let bf_blob = "blob_backfill_rev5";
    let bf_sha = sha256_digest(b"manifest-backfill-rev5");
    let bf_sig = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        5,
        bf_blob,
        bf_sha,
        [0u8; 32],
        1,
        &owner,
        &owner_dev,
    );
    let (st, err_body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "expected_blob_id": leg_blob,
            "expected_key_version": 1,
            "expected_revision": 1,
            "new_blob_id": bf_blob,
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
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(err_body["error"]["code"], "COMMITMENT_CONFLICT");

    // Valid one-time legacy backfill adopting manifest.revision = 5!
    let (st, ok_body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "expected_blob_id": leg_blob,
            "expected_key_version": 1,
            "new_blob_id": bf_blob,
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
    assert_eq!(st, StatusCode::OK, "legacy backfill failed: {ok_body}");
    assert_eq!(ok_body["current_revision"], 5);
    assert_eq!(ok_body["prev_blob_sha256_hex"], hex::encode([0u8; 32]));

    // Second backfill attempt omitting expected_revision MUST fail with 409 COMMITMENT_CONFLICT!
    let (st, err_body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "expected_blob_id": bf_blob,
            "expected_key_version": 1,
            "new_blob_id": "blob_repeat_backfill",
            "new_blob_sha256_hex": hex::encode(bf_sha),
            "new_revision": 6,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": bf_sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(err_body["error"]["code"], "COMMITMENT_CONFLICT");

    // Once committed, retrieval emits BOTH current_blob_sha256_hex = Some and current_revision = Some(5).
    let (ret_st, ret_body) = retrieve_envelopes(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(ret_st, StatusCode::OK);
    assert_eq!(ret_body["current_revision"], 5);
    assert_eq!(
        ret_body["capability_claim"]["claims"]["current_revision"],
        5
    );
    assert_eq!(
        ret_body["capability_claim"]["claims"]["current_blob_sha256_hex"],
        hex::encode(bf_sha)
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn m2_cas_conflicts_viewer_rejection_dpop_ratchet_and_abac_fallback() {
    let server = TestServer::spawn(ServerOpts::default()).await;
    let owner = provision_actor(
        &server.client,
        &server.base_url,
        &server.clock,
        &server.bootstrap_token,
        "owner@sec.test",
        "OwnerPass!12345",
        true,
    )
    .await;
    let editor = provision_actor(
        &server.client,
        &server.base_url,
        &server.clock,
        &server.bootstrap_token,
        "editor@sec.test",
        "EditorPass!12345",
        false,
    )
    .await;
    let viewer = provision_actor(
        &server.client,
        &server.base_url,
        &server.clock,
        &server.bootstrap_token,
        "viewer@sec.test",
        "ViewerPass!12345",
        false,
    )
    .await;

    let owner_dev = enroll_device(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        "dev_owner_sec",
    )
    .await;
    let editor_dev = enroll_device(
        &server.client,
        &server.base_url,
        &server.clock,
        &editor,
        "dev_editor_sec",
    )
    .await;
    let viewer_dev = enroll_device(
        &server.client,
        &server.base_url,
        &server.clock,
        &viewer,
        "dev_viewer_sec",
    )
    .await;
    register_root_and_genesis_roster(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
    )
    .await;
    register_root_and_genesis_roster(
        &server.client,
        &server.base_url,
        &server.clock,
        &editor,
        &editor_dev,
    )
    .await;
    register_root_and_genesis_roster(
        &server.client,
        &server.base_url,
        &server.clock,
        &viewer,
        &viewer_dev,
    )
    .await;

    let ws_id = "ws_m2_sec";
    let auth1_hash = publish_authority(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        1,
        1,
        [0u8; 32],
        vec![(&owner, WorkspaceAuthorityRole::Owner)],
    )
    .await;
    // Publish seq=2 adding editor & viewer (also enables authority_seq regression test 2 -> 1)!
    let auth2_hash = publish_authority(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        2,
        1,
        auth1_hash,
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&editor, WorkspaceAuthorityRole::Editor),
            (&viewer, WorkspaceAuthorityRole::Viewer),
        ],
    )
    .await;

    // Create manifest at authority_seq = 2
    let wkek_v1 = [0x55u8; 32];
    let man_blob1 = "blob_sec_man_1";
    let man_sha1 = sha256_digest(b"sec-manifest-1");
    let (wkek_comm1, _) = build_wkek_commitment_json(
        ws_id,
        1,
        [0u8; 32],
        2,
        auth2_hash,
        &wkek_v1,
        &[&owner_dev, &editor_dev, &viewer_dev],
        &owner,
        &owner_dev,
        server.clock.now().timestamp(),
    );
    let man_sig1 = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        1,
        man_blob1,
        man_sha1,
        [0u8; 32],
        2,
        &owner,
        &owner_dev,
    );
    let (st, _) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": man_blob1,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &owner_dev, &wkek_v1),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &editor_dev, &wkek_v1),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &viewer_dev, &wkek_v1),
            ],
            "wkek_commitment": wkek_comm1,
            "blob_ciphertext_sha256_hex": hex::encode(man_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Create committed doc at authority_seq = 2
    let doc_id = "res_sec_doc";
    let doc_blob1 = "blob_sec_doc_1";
    let doc_sha1 = sha256_digest(b"sec-doc-1");
    let doc_sig1 = sign_blob_commitment_b64(
        ws_id, doc_id, 1, 1, doc_blob1, doc_sha1, [0u8; 32], 2, &owner, &owner_dev,
    );
    let (st, _) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": doc_blob1,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(doc_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 1. Missing DPoP on /commitment MUST return 401 DPOP_PROOF_MISSING even when require_device_pop=false.
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&owner),
        true,
        None,
        Some(json!({
            "expected_blob_id": doc_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(doc_sha1),
            "expected_revision": 1,
            "new_blob_id": "blob_no_dpop",
            "new_blob_sha256_hex": hex::encode(doc_sha1),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "DPOP_PROOF_MISSING");

    // 2. Viewer rejected on doc /commitment AND manifest /commitment (HTTP 403) AND direct store call (403)!
    let viewer_blob = "blob_viewer_forgery";
    let viewer_sha = sha256_digest(b"viewer-forgery");
    let viewer_doc_sig = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        1,
        2,
        viewer_blob,
        viewer_sha,
        doc_sha1,
        2,
        &viewer,
        &viewer_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&viewer),
        true,
        Some(&viewer_dev),
        Some(json!({
            "expected_blob_id": doc_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(doc_sha1),
            "expected_revision": 1,
            "new_blob_id": viewer_blob,
            "new_blob_sha256_hex": hex::encode(viewer_sha),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": viewer_doc_sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "viewer doc commit: {body}");

    let viewer_man_sig = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        viewer_blob,
        viewer_sha,
        man_sha1,
        2,
        &viewer,
        &viewer_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"),
        Some(&viewer),
        true,
        Some(&viewer_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(man_sha1),
            "expected_revision": 1,
            "new_blob_id": viewer_blob,
            "new_blob_sha256_hex": hex::encode(viewer_sha),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": viewer_man_sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "viewer manifest commit: {body}");

    // Store-layer defense-in-depth: direct commit_resource_blob by Viewer MUST fail with Forbidden!
    let viewer_sig_bytes: [u8; 64] = BASE64_STANDARD
        .decode(&viewer_doc_sig)
        .unwrap()
        .try_into()
        .unwrap();
    let store_err = server
        .key_vault
        .commit_resource_blob(CommitResourceBlobInput {
            workspace_id: WorkspaceId::new(ws_id).unwrap(),
            resource_id: ResourceId::new(doc_id).unwrap(),
            expected_blob_id: BlobId::new(doc_blob1).unwrap(),
            expected_key_version: 1,
            expected_blob_sha256: Some(doc_sha1),
            expected_revision: Some(1),
            new_blob_id: BlobId::new(viewer_blob).unwrap(),
            new_blob_sha256: viewer_sha,
            new_revision: 2,
            authority_seq: 2,
            signer_user_id: UserId::new(&viewer.user_id).unwrap(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: DeviceId::new(&viewer_dev.device_id).unwrap(),
            signature_algorithm: SigningAlgorithm::Ed25519,
            signature: viewer_sig_bytes,
            pq_signature: None,
            enforce_stale_wkek: true,
            now: server.clock.now(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(store_err, ServerError::Forbidden(_)),
        "expected store-level Forbidden for Viewer, got {store_err:?}"
    );

    // 3. CAS conflicts: authority_seq regression (2 -> 1) -> 409 COMMITMENT_CONFLICT.
    let doc_blob2 = "blob_sec_doc_2";
    let doc_sha2 = sha256_digest(b"sec-doc-2");
    let reg_sig = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        1,
        2,
        doc_blob2,
        doc_sha2,
        doc_sha1,
        1, // regressed below committed 2!
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": doc_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(doc_sha1),
            "expected_revision": 1,
            "new_blob_id": doc_blob2,
            "new_blob_sha256_hex": hex::encode(doc_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": reg_sig,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "COMMITMENT_CONFLICT");

    // Bad signature -> 400 BLOB_COMMITMENT_INVALID; Phase-2 alg -> 400 BLOB_COMMITMENT_INVALID.
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": doc_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(doc_sha1),
            "expected_revision": 1,
            "new_blob_id": doc_blob2,
            "new_blob_sha256_hex": hex::encode(doc_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": BASE64_STANDARD.encode([0xAAu8; 64]),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_INVALID");

    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": doc_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(doc_sha1),
            "expected_revision": 1,
            "new_blob_id": doc_blob2,
            "new_blob_sha256_hex": hex::encode(doc_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519-mldsa65",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": BASE64_STANDARD.encode([0xAAu8; 64]),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_INVALID");

    // 4. One-way commitment ratchet on /v1/keys/rotate even when VEIL_REQUIRE_BLOB_COMMITMENTS=false:
    // Rotating already-committed doc WITHOUT commitment fields MUST return 409 BLOB_COMMITMENT_REQUIRED!
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        "/v1/keys/rotate",
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "workspace_id": ws_id,
            "resource_id": doc_id,
            "new_blob_id": "blob_uncommitted_rotate",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": owner_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 2),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_REQUIRED");

    // 5. Manifest ABAC WorkspaceManage fallback: add Allow rule matching ONLY WorkspaceManage ->
    // Owner's manifest /commitment SUCCEEDS via fallback while Editor is denied ABAC_POLICY_NOT_SATISFIED!
    let now = server.clock.now();
    server
        .policy
        .create_abac_rule(AbacRule {
            rule_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(ws_id).unwrap(),
            resource_id: None,
            effect: AbacEffect::Allow,
            priority: 100,
            condition: AbacCondition::ActionIn {
                actions: vec![PolicyAction::WorkspaceManage],
            },
            capabilities: None,
            enabled: true,
            created_by: UserId::new(&owner.user_id).unwrap(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let man_blob2 = "blob_sec_man_2";
    let man_sha2 = sha256_digest(b"sec-manifest-2");
    let man_sig2 = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        man_blob2,
        man_sha2,
        man_sha1,
        2,
        &owner,
        &owner_dev,
    );
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(man_sha1),
            "expected_revision": 1,
            "new_blob_id": man_blob2,
            "new_blob_sha256_hex": hex::encode(man_sha2),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig2,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "owner manifest WorkspaceManage fallback failed: {body}"
    );
    assert_eq!(body["current_revision"], 2);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn m2_require_blob_commitments_flag_enforces_fail_closed_create_rotate_and_retrieve() {
    let server = TestServer::spawn(ServerOpts {
        require_blob_commitments: true,
        require_signed_rosters: false,
        require_device_pop: false,
    })
    .await;
    let owner = provision_actor(
        &server.client,
        &server.base_url,
        &server.clock,
        &server.bootstrap_token,
        "owner@strict.test",
        "OwnerPass!12345",
        true,
    )
    .await;
    let owner_dev = enroll_device(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        "dev_owner_strict",
    )
    .await;
    register_root_and_genesis_roster(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
    )
    .await;

    let ws_id = "ws_m2_strict";
    let _auth_hash = publish_authority(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        1,
        1,
        [0u8; 32],
        vec![(&owner, WorkspaceAuthorityRole::Owner)],
    )
    .await;

    // 1. Create without commitment MUST fail with 409 BLOB_COMMITMENT_REQUIRED!
    let wkek = [0x77u8; 32];
    let (st, body) = send_req(
        &server.client,
        &server.base_url,
        &server.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": "blob_uncommitted",
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &owner_dev, &wkek),
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_REQUIRED");

    // 2. Seed a pre-ADR-005 legacy uncommitted resource directly in store; retrieval under
    //    VEIL_REQUIRE_BLOB_COMMITMENTS=true MUST fail closed with 409 BLOB_COMMITMENT_REQUIRED!
    let now = server.clock.now();
    server
        .key_vault
        .create_opaque_resource(OpaqueResourceRecord {
            workspace_id: WorkspaceId::new(ws_id).unwrap(),
            resource_id: ResourceId::new("res_legacy_strict").unwrap(),
            current_blob_id: BlobId::new("blob_legacy_strict").unwrap(),
            current_key_version: 1,
            classification_tags: vec![],
            created_by: UserId::new(&owner.user_id).unwrap(),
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
        })
        .await
        .unwrap();

    let (ret_st, ret_body) = retrieve_envelopes(
        &server.client,
        &server.base_url,
        &server.clock,
        &owner,
        &owner_dev,
        ws_id,
        "res_legacy_strict",
    )
    .await;
    assert_eq!(ret_st, StatusCode::CONFLICT);
    assert_eq!(ret_body["error"]["code"], "BLOB_COMMITMENT_REQUIRED");
}

#[test]
fn m2_openapi_3_1_documents_commitment_endpoint_and_schemas() {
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

    let commit_op =
        &spec["paths"]["/v1/workspaces/{workspace_id}/resources/{resource_id}/commitment"]["post"];
    let security_schemes = commit_op["security"].as_array().unwrap();
    assert_eq!(security_schemes.len(), 1);
    let sec_obj = security_schemes[0].as_object().unwrap();
    for scheme in ["bearerAuth", "totpStepUp", "deviceId", "deviceDpop"] {
        assert!(sec_obj.contains_key(scheme), "missing scheme {scheme}");
    }

    let schemas = spec["components"]["schemas"].as_object().unwrap();
    assert!(schemas.contains_key("CommitResourceBlobRequest"));
    assert!(schemas.contains_key("CommitResourceBlobResponse"));
    for field in [
        "current_blob_id",
        "current_blob_sha256_hex",
        "current_revision",
    ] {
        assert!(schemas["CapabilityClaims"]["properties"][field].is_object());
    }
    for field in [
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
        assert!(schemas["KeyEnvelopeAccessResponse"]["properties"][field].is_object());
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
            .expect("VEIL_TEST_DATABASE_URL must be set for live-PG tests");
        let base_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&db_url)
            .await
            .expect("connect base pool to live PostgreSQL");

        let schema_name = format!("veil_m2_t_{}", Uuid::new_v4().simple());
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
#[allow(clippy::too_many_lines)]
async fn m2_live_pg_migration_0013_constraints_parity_and_concurrent_cas_zero_deadlocks() {
    let isolated = IsolatedPgSchema::create(24).await;
    let pool = isolated.pool.clone();

    let pg_identity = PostgresIdentityStore::new(pool.clone());
    pg_identity
        .migrate()
        .await
        .expect("second idempotent migrate()");

    let applied_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _veil_schema_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(applied_count, 14);

    let mig13_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM _veil_schema_migrations WHERE version = 13 AND name = '0013_blob_commitments_and_audit_checkpoints')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(mig13_exists);

    // Replay all 36 standalone DDL statements inside a rolled-back transaction to prove SQL idempotency.
    {
        let mut tx = pool.begin().await.unwrap();
        let stripped: String = MIGRATION_0013_STR
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        let stmts: Vec<&str> = stripped
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(stmts.len(), 36);
        for stmt in stmts {
            sqlx::query(stmt)
                .execute(&mut *tx)
                .await
                .expect("idempotent 0013 DDL replay failed");
        }
        tx.rollback().await.unwrap();
    }

    // Spawn live HTTP server backed by real PostgreSQL stores.
    let bootstrap_token = format!("pg_m2_boot_{}", Uuid::new_v4().simple());
    let cfg = Arc::new(make_config(ServerOpts::default(), &bootstrap_token));
    let clock = Arc::new(ManualClock::new(1_770_500_000));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let pg_identity = Arc::new(pg_identity);
    let pg_policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let pg_kv = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
    let pg_audit = Arc::new(PostgresAuditStore::new(pool.clone()));
    let state = AppState::with_all_stores_and_dpop(
        cfg,
        pg_identity.clone(),
        pg_policy,
        pg_kv.clone(),
        pg_audit,
        Arc::new(PostgresExchangeSessionStore::new(pool.clone())),
        Arc::new(PostgresDpopNonceStore::new(pool.clone())),
        clock_dyn,
    )
    .unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let client = Client::new();

    let suffix = Uuid::new_v4().simple().to_string();
    let owner = provision_actor(
        &client,
        &base_url,
        &clock,
        &bootstrap_token,
        &format!("pg_owner_{suffix}@m2.test"),
        "PgOwnerPass!12345",
        true,
    )
    .await;
    let editor = provision_actor(
        &client,
        &base_url,
        &clock,
        &bootstrap_token,
        &format!("pg_editor_{suffix}@m2.test"),
        "PgEditorPass!12345",
        false,
    )
    .await;

    let owner_dev_id = format!("dev_pg_owner_{suffix}");
    let editor_dev_id = format!("dev_pg_editor_{suffix}");
    let owner_dev = enroll_device(&client, &base_url, &clock, &owner, &owner_dev_id).await;
    let editor_dev = enroll_device(&client, &base_url, &clock, &editor, &editor_dev_id).await;
    register_root_and_genesis_roster(&client, &base_url, &clock, &owner, &owner_dev).await;
    register_root_and_genesis_roster(&client, &base_url, &clock, &editor, &editor_dev).await;

    let ws_id = format!("ws_pg_m2_{suffix}");
    let auth1_hash = publish_authority(
        &client,
        &base_url,
        &clock,
        &owner,
        &owner_dev,
        &ws_id,
        1,
        1,
        [0u8; 32],
        vec![(&owner, WorkspaceAuthorityRole::Owner)],
    )
    .await;
    let auth2_hash = publish_authority(
        &client,
        &base_url,
        &clock,
        &owner,
        &owner_dev,
        &ws_id,
        2,
        1,
        auth1_hash,
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&editor, WorkspaceAuthorityRole::Editor),
        ],
    )
    .await;

    // Verify Postgres CHECK constraint chk_opaque_resources_commitment_consistency rejects partial state (23514)!
    {
        let mut tx = pool.begin().await.unwrap();
        let err = sqlx::query(
            "INSERT INTO opaque_resources \
             (workspace_id, resource_id, current_blob_id, current_key_version, \
              classification_tags_json, created_by, created_at, updated_at, \
              current_blob_sha256) \
             VALUES ($1, 'res_bad_chk', 'blob_bad', 1, '[]'::jsonb, $2, NOW(), NOW(), $3)",
        )
        .bind(&ws_id)
        .bind(&owner.user_id)
        .bind([0xAAu8; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap_err();
        let code = err
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code);
        assert_eq!(
            code.as_deref(),
            Some("23514"),
            "expected check_violation 23514, got {err:?}"
        );
        tx.rollback().await.unwrap();
    }

    // Create manifest & doc on live PostgreSQL!
    let wkek_v1 = [0x33u8; 32];
    let man_blob1 = format!("blob_pg_man1_{suffix}");
    let man_sha1 = sha256_digest(b"pg-man-1");
    let (wkek_comm1, _) = build_wkek_commitment_json(
        &ws_id,
        1,
        [0u8; 32],
        2,
        auth2_hash,
        &wkek_v1,
        &[&owner_dev, &editor_dev],
        &owner,
        &owner_dev,
        clock.now().timestamp(),
    );
    let man_sig1 = sign_blob_commitment_b64(
        &ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        1,
        &man_blob1,
        man_sha1,
        [0u8; 32],
        2,
        &owner,
        &owner_dev,
    );
    let (st, body) = send_req(
        &client,
        &base_url,
        &clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": man_blob1,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &owner_dev, &wkek_v1),
                wrap_envelope_json(&ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &editor_dev, &wkek_v1),
            ],
            "wkek_commitment": wkek_comm1,
            "blob_ciphertext_sha256_hex": hex::encode(man_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "PG manifest create failed: {body}");

    let doc_id = format!("res_pg_doc_{suffix}");
    let doc_blob1 = format!("blob_pg_doc1_{suffix}");
    let doc_sha1 = sha256_digest(b"pg-doc-1");
    let doc_sig1 = sign_blob_commitment_b64(
        &ws_id,
        &doc_id,
        1,
        1,
        &doc_blob1,
        doc_sha1,
        [0u8; 32],
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &client,
        &base_url,
        &clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/envelopes"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "current_blob_id": doc_blob1,
            "key_version": 1,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(doc_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "PG doc create failed: {body}");

    // Concurrent CAS race on the SAME document (8 tasks racing rev 1 -> 2):
    // Exactly 1 MUST win (200 OK), remaining 7 MUST return 409 COMMITMENT_CONFLICT, ZERO 500s / 40P01s!
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    let owner_arc = Arc::new(owner);
    let owner_dev_arc = Arc::new(owner_dev);
    let editor_arc = Arc::new(editor);
    let editor_dev_arc = Arc::new(editor_dev);

    for idx in 0..8usize {
        let b = barrier.clone();
        let c = client.clone();
        let u = base_url.clone();
        let clk = clock.clone();
        let ws = ws_id.clone();
        let did = doc_id.clone();
        let old_b = doc_blob1.clone();
        let actor = if idx % 2 == 0 {
            owner_arc.clone()
        } else {
            editor_arc.clone()
        };
        let dev = if idx % 2 == 0 {
            owner_dev_arc.clone()
        } else {
            editor_dev_arc.clone()
        };
        handles.push(tokio::spawn(async move {
            let new_blob = format!("blob_race_{idx}_{}", Uuid::new_v4().simple());
            let new_sha = sha256_digest(format!("race-body-{idx}").as_bytes());
            let sig = sign_blob_commitment_b64(
                &ws, &did, 1, 2, &new_blob, new_sha, doc_sha1, 2, &actor, &dev,
            );
            b.wait().await;
            send_req(
                &c,
                &u,
                &clk,
                Method::POST,
                &format!("/v1/workspaces/{ws}/resources/{did}/commitment"),
                Some(&actor),
                true,
                Some(&dev),
                Some(json!({
                    "expected_blob_id": old_b,
                    "expected_key_version": 1,
                    "expected_blob_sha256_hex": hex::encode(doc_sha1),
                    "expected_revision": 1,
                    "new_blob_id": new_blob,
                    "new_blob_sha256_hex": hex::encode(new_sha),
                    "new_revision": 2,
                    "commitment_signature_algorithm": "ed25519",
                    "commitment_authority_seq": 2,
                    "commitment_signer_root_generation": 1,
                    "commitment_signer_roster_seq": 1,
                    "commitment_signature_b64": sig,
                })),
            )
            .await
        }));
    }

    let mut winners = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        let (status, body) = h.await.unwrap();
        let body_str = body.to_string();
        assert_ne!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "HTTP 500 / potential 40P01 deadlock: {body_str}"
        );
        assert!(
            !body_str.contains("40P01") && !body_str.to_ascii_lowercase().contains("deadlock"),
            "deadlock detected: {body_str}"
        );
        if status == StatusCode::OK {
            winners += 1;
            assert_eq!(body["current_revision"], 2);
        } else {
            assert_eq!(status, StatusCode::CONFLICT, "unexpected: {body_str}");
            assert_eq!(body["error"]["code"], "COMMITMENT_CONFLICT");
            conflicts += 1;
        }
    }
    assert_eq!(winners, 1, "exactly 1 concurrent CAS writer must win");
    assert_eq!(conflicts, 7, "remaining 7 concurrent writers must get 409");

    // Verify all 3 Iteration-2 Postgres-vs-InMemory parity fixes on live PostgreSQL!
    verify_iter2_parity_defects_fixed(
        &client,
        &base_url,
        &clock,
        pg_identity.as_ref(),
        pg_kv.as_ref(),
        &ws_id,
        &doc_id,
        2,
        owner_arc.as_ref(),
        owner_dev_arc.as_ref(),
        editor_arc.as_ref(),
        editor_dev_arc.as_ref(),
    )
    .await;

    clock.advance(5);
    server_handle.abort();
    let _ = server_handle.await;
    drop(pg_identity);
    drop(pg_kv);
    drop(pool);
    isolated.cleanup().await;
}

/// Shared Postgres & `InMemory` parity regression harness for M2 Iteration 2 defects:
/// 1. `u64 > i64::MAX` (`(i64::MAX as u64) + 1` and `u64::MAX`) returns `400 BLOB_COMMITMENT_INVALID`
///    uniformly across `/envelopes`, `/v1/keys/rotate`, `/commitment`, and direct `KeyVaultStore` calls.
/// 2. Inactive/suspended signer submitting a conflicting `expected_revision` (or duplicate DEK)
///    receives `409 COMMITMENT_CONFLICT` (or `409 WRAPPED_DEK_ALREADY_EXISTS`), NOT `403 ACCOUNT_INACTIVE`,
///    and receives `403 ACCOUNT_INACTIVE` once the transition itself is non-conflicting.
/// 3. Pre-populated commitment columns or `current_revision != 1` on `resource` passed to
///    `create_resource_with_envelopes_and_blob_commitment` or
///    `create_resource_with_workspace_wrapped_dek_and_commitment` returns `400 BLOB_COMMITMENT_INVALID`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn verify_iter2_parity_defects_fixed<I: IdentityStore, K: KeyVaultStore>(
    client: &Client,
    base_url: &str,
    clock: &ManualClock,
    identity: &I,
    key_vault: &K,
    ws_id: &str,
    committed_doc_id: &str,
    authority_seq: u64,
    owner: &Actor,
    owner_dev: &DeviceBundle,
    editor: &Actor,
    editor_dev: &DeviceBundle,
) {
    const OVER_I64_MAX: u64 = (i64::MAX as u64) + 1;
    let now = clock.now();
    let ws = WorkspaceId::new(ws_id.to_owned()).unwrap();
    let doc_res_id = ResourceId::new(committed_doc_id.to_owned()).unwrap();
    let current_doc = key_vault
        .find_opaque_resource(&ws, &doc_res_id)
        .await
        .unwrap()
        .expect("committed doc must exist");
    let current_rev = current_doc.current_revision;
    let current_sha = current_doc
        .current_blob_sha256
        .expect("committed doc must have sha256");
    let current_blob_id = current_doc.current_blob_id.clone();

    let dummy_sha = sha256_digest(b"iter2-parity-dummy-blob");
    let dummy_sig = BASE64_STANDARD.encode([0x42u8; 64]);

    // -------------------------------------------------------------------------
    // Defect 1: u64 > i64::MAX must return 400 BLOB_COMMITMENT_INVALID uniformly
    // -------------------------------------------------------------------------

    // 1a. HTTP POST .../envelopes (create) — authority_seq, root_generation, roster_seq
    for (field, val) in [
        ("commitment_authority_seq", OVER_I64_MAX),
        ("commitment_signer_root_generation", u64::MAX),
        ("commitment_signer_roster_seq", OVER_I64_MAX),
    ] {
        let mut payload = json!({
            "current_blob_id": format!("blob_d1_create_{}", Uuid::new_v4().simple()),
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(dummy_sha),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": authority_seq,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": dummy_sig,
        });
        payload[field] = json!(val);
        let probe_res = format!("res_d1_create_{}", Uuid::new_v4().simple());
        let (st, body) = send_req(
            client,
            base_url,
            clock,
            Method::POST,
            &format!("/v1/workspaces/{ws_id}/resources/{probe_res}/envelopes"),
            Some(owner),
            true,
            Some(owner_dev),
            Some(payload),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "create {field}={val} expected 400, got {st}: {body}"
        );
        assert_eq!(
            body["error"]["code"], "BLOB_COMMITMENT_INVALID",
            "create {field}={val} expected BLOB_COMMITMENT_INVALID, got: {body}"
        );
    }

    // 1b. HTTP POST /v1/keys/rotate — expected_revision, new_revision, authority_seq, root_gen, roster_seq
    for (field, val) in [
        ("expected_revision", OVER_I64_MAX),
        ("new_revision", u64::MAX),
        ("commitment_authority_seq", OVER_I64_MAX),
        ("commitment_signer_root_generation", u64::MAX),
        ("commitment_signer_roster_seq", OVER_I64_MAX),
    ] {
        let mut payload = json!({
            "workspace_id": ws_id,
            "resource_id": committed_doc_id,
            "new_blob_id": format!("blob_d1_rot_{}", Uuid::new_v4().simple()),
            "new_key_version": current_doc.current_key_version + 1,
            "expected_current_key_version": current_doc.current_key_version,
            "device_id": owner_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, current_doc.current_key_version + 1),
            "new_blob_ciphertext_sha256_hex": hex::encode(dummy_sha),
            "expected_revision": current_rev,
            "new_revision": current_rev + 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": authority_seq,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": dummy_sig,
        });
        payload[field] = json!(val);
        let (st, body) = send_req(
            client,
            base_url,
            clock,
            Method::POST,
            "/v1/keys/rotate",
            Some(owner),
            true,
            Some(owner_dev),
            Some(payload),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "rotate {field}={val} expected 400, got {st}: {body}"
        );
        assert_eq!(
            body["error"]["code"], "BLOB_COMMITMENT_INVALID",
            "rotate {field}={val} expected BLOB_COMMITMENT_INVALID, got: {body}"
        );
    }

    // 1c. HTTP POST .../commitment — expected_revision, new_revision, authority_seq, root_gen, roster_seq
    for (field, val) in [
        ("expected_revision", OVER_I64_MAX),
        ("new_revision", u64::MAX),
        ("commitment_authority_seq", OVER_I64_MAX),
        ("commitment_signer_root_generation", u64::MAX),
        ("commitment_signer_roster_seq", OVER_I64_MAX),
    ] {
        let mut payload = json!({
            "expected_blob_id": current_blob_id.as_str(),
            "expected_key_version": current_doc.current_key_version,
            "expected_blob_sha256_hex": hex::encode(current_sha),
            "expected_revision": current_rev,
            "new_blob_id": format!("blob_d1_cas_{}", Uuid::new_v4().simple()),
            "new_blob_sha256_hex": hex::encode(dummy_sha),
            "new_revision": current_rev + 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": authority_seq,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": dummy_sig,
        });
        payload[field] = json!(val);
        let (st, body) = send_req(
            client,
            base_url,
            clock,
            Method::POST,
            &format!("/v1/workspaces/{ws_id}/resources/{committed_doc_id}/commitment"),
            Some(owner),
            true,
            Some(owner_dev),
            Some(payload),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "commitment {field}={val} expected 400, got {st}: {body}"
        );
        assert_eq!(
            body["error"]["code"], "BLOB_COMMITMENT_INVALID",
            "commitment {field}={val} expected BLOB_COMMITMENT_INVALID, got: {body}"
        );
    }

    // 1d. Direct KeyVaultStore calls (bypassing HTTP parser) MUST also return 400 BLOB_COMMITMENT_INVALID!
    let owner_user_id = UserId::new(owner.user_id.clone()).unwrap();
    let owner_device_id = DeviceId::new(owner_dev.device_id.clone()).unwrap();
    for (root_gen, roster_seq) in [(OVER_I64_MAX, 1), (1, u64::MAX)] {
        let err = key_vault
            .commit_resource_blob(CommitResourceBlobInput {
                workspace_id: ws.clone(),
                resource_id: doc_res_id.clone(),
                expected_blob_id: current_blob_id.clone(),
                expected_key_version: current_doc.current_key_version,
                expected_blob_sha256: Some(current_sha),
                expected_revision: Some(current_rev),
                new_blob_id: BlobId::new(format!("blob_d1_store_{}", Uuid::new_v4().simple()))
                    .unwrap(),
                new_blob_sha256: dummy_sha,
                new_revision: current_rev + 1,
                authority_seq,
                signer_user_id: owner_user_id.clone(),
                signer_root_generation: root_gen,
                signer_roster_seq: roster_seq,
                signer_device_id: owner_device_id.clone(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                signature: [0x11u8; 64],
                pq_signature: None,
                enforce_stale_wkek: true,
                now,
            })
            .await
            .expect_err("store commit_resource_blob must reject u64 > i64::MAX");
        assert!(
            matches!(
                err,
                ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    ..
                }
            ),
            "expected BLOB_COMMITMENT_INVALID for root_gen={root_gen} roster_seq={roster_seq}, got {err:?}"
        );
    }

    let make_uncommitted_doc = |res_id: &ResourceId, blob_id: &BlobId| OpaqueResourceRecord {
        workspace_id: ws.clone(),
        resource_id: res_id.clone(),
        current_blob_id: blob_id.clone(),
        current_key_version: 1,
        classification_tags: vec![],
        created_by: owner_user_id.clone(),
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
    };
    let make_valid_env = |res_id: &ResourceId, key_version: u32| WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: ws.clone(),
        resource_id: res_id.clone(),
        recipient_user_id: owner_user_id.clone(),
        recipient_device_id: owner_device_id.clone(),
        key_version,
        wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: [0x21u8; 32],
        kem_ciphertext: Some(vec![0x22u8; 1088]),
        nonce: [0x23u8; 12],
        wrapped_key_ciphertext: vec![0x24u8; 48],
        integrity_tag: [0x25u8; 16],
        aad_context: b"iter2-parity-aad".to_vec(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    let make_valid_dek =
        |res_id: &ResourceId, key_version: u32, dek_id: Uuid| WorkspaceWrappedDekRecord {
            wrapped_dek_id: dek_id,
            workspace_id: ws.clone(),
            resource_id: res_id.clone(),
            key_version,
            wk_version: 1,
            wrap_algorithm: CipherSuite::Aes256Gcm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            nonce: [0x31u8; 12],
            wrapped_dek_ciphertext: vec![0x32u8; 32],
            integrity_tag: [0x33u8; 16],
            aad_context: b"iter2-parity-dek-aad".to_vec(),
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        };

    // Direct store create with authority_seq > i64::MAX must return BLOB_COMMITMENT_INVALID.
    {
        let r_id =
            ResourceId::new(format!("res_d1_store_env_{}", Uuid::new_v4().simple())).unwrap();
        let b_id = BlobId::new(format!("blob_d1_store_env_{}", Uuid::new_v4().simple())).unwrap();
        let err = key_vault
            .create_resource_with_envelopes_and_blob_commitment(
                make_uncommitted_doc(&r_id, &b_id),
                vec![make_valid_env(&r_id, 1)],
                None,
                false,
                Some(BlobCommitmentSubmission {
                    expected_revision: None,
                    revision: 1,
                    blob_sha256: dummy_sha,
                    authority_seq: OVER_I64_MAX,
                    signer_user_id: owner_user_id.clone(),
                    signer_root_generation: 1,
                    signer_roster_seq: 1,
                    signer_device_id: owner_device_id.clone(),
                    signature_algorithm: SigningAlgorithm::Ed25519,
                    signature: [0x44u8; 64],
                    pq_signature: None,
                }),
                false,
            )
            .await
            .expect_err(
                "store create_resource_with_envelopes must reject authority_seq > i64::MAX",
            );
        assert!(
            matches!(
                err,
                ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    ..
                }
            ),
            "expected BLOB_COMMITMENT_INVALID on store create envelopes, got {err:?}"
        );
    }
    {
        let r_id =
            ResourceId::new(format!("res_d1_store_dek_{}", Uuid::new_v4().simple())).unwrap();
        let b_id = BlobId::new(format!("blob_d1_store_dek_{}", Uuid::new_v4().simple())).unwrap();
        let err = key_vault
            .create_resource_with_workspace_wrapped_dek_and_commitment(
                make_uncommitted_doc(&r_id, &b_id),
                make_valid_dek(&r_id, 1, Uuid::new_v4()),
                false,
                false,
                Some(BlobCommitmentSubmission {
                    expected_revision: None,
                    revision: 1,
                    blob_sha256: dummy_sha,
                    authority_seq,
                    signer_user_id: owner_user_id.clone(),
                    signer_root_generation: u64::MAX,
                    signer_roster_seq: 1,
                    signer_device_id: owner_device_id.clone(),
                    signature_algorithm: SigningAlgorithm::Ed25519,
                    signature: [0x44u8; 64],
                    pq_signature: None,
                }),
                false,
            )
            .await
            .expect_err(
                "store create_resource_with_workspace_wrapped_dek must reject root_gen > i64::MAX",
            );
        assert!(
            matches!(
                err,
                ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    ..
                }
            ),
            "expected BLOB_COMMITMENT_INVALID on store create dek, got {err:?}"
        );
    }

    // -------------------------------------------------------------------------
    // Defect 3: Pre-populated commitment columns or current_revision != 1 on
    //           create_resource_with_*_and_commitment -> 400 BLOB_COMMITMENT_INVALID
    // -------------------------------------------------------------------------
    for bad_case in ["pre_populated_commitment", "non_one_revision"] {
        let r_env =
            ResourceId::new(format!("res_d3_env_{bad_case}_{}", Uuid::new_v4().simple())).unwrap();
        let b_env = BlobId::new(format!("blob_d3_env_{}", Uuid::new_v4().simple())).unwrap();
        let mut bad_res_env = make_uncommitted_doc(&r_env, &b_env);
        if bad_case == "pre_populated_commitment" {
            bad_res_env.current_blob_sha256 = Some(dummy_sha);
            bad_res_env.prev_blob_sha256 = Some([0u8; 32]);
            bad_res_env.commitment_authority_seq = Some(authority_seq);
            bad_res_env.commitment_signer_user_id = Some(owner_user_id.clone());
            bad_res_env.commitment_signer_root_generation = Some(1);
            bad_res_env.commitment_signer_roster_seq = Some(1);
            bad_res_env.commitment_signer_device_id = Some(owner_device_id.clone());
            bad_res_env.commitment_signature_algorithm = Some(SigningAlgorithm::Ed25519);
            bad_res_env.commitment_signature = Some([0x55u8; 64]);
        } else {
            bad_res_env.current_revision = 5;
        }
        let err = key_vault
            .create_resource_with_envelopes_and_blob_commitment(
                bad_res_env.clone(),
                vec![make_valid_env(&r_env, 1)],
                None,
                false,
                None,
                false,
            )
            .await
            .expect_err("create_resource_with_envelopes must reject pre-populated/non-1 resource");
        assert!(
            matches!(
                err,
                ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    ..
                }
            ),
            "expected BLOB_COMMITMENT_INVALID for {bad_case} on create envelopes, got {err:?}"
        );

        let r_dek =
            ResourceId::new(format!("res_d3_dek_{bad_case}_{}", Uuid::new_v4().simple())).unwrap();
        let b_dek = BlobId::new(format!("blob_d3_dek_{}", Uuid::new_v4().simple())).unwrap();
        let mut bad_res_dek = bad_res_env;
        bad_res_dek.resource_id = r_dek.clone();
        bad_res_dek.current_blob_id = b_dek;
        let err = key_vault
            .create_resource_with_workspace_wrapped_dek_and_commitment(
                bad_res_dek,
                make_valid_dek(&r_dek, 1, Uuid::new_v4()),
                false,
                false,
                None,
                false,
            )
            .await
            .expect_err("create_resource_with_workspace_wrapped_dek must reject pre-populated/non-1 resource");
        assert!(
            matches!(
                err,
                ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    ..
                }
            ),
            "expected BLOB_COMMITMENT_INVALID for {bad_case} on create dek, got {err:?}"
        );
    }

    // -------------------------------------------------------------------------
    // Defect 2: Suspended signer precedence parity across Postgres & InMemory
    // -------------------------------------------------------------------------
    let editor_user_id = UserId::new(editor.user_id.clone()).unwrap();
    let editor_device_id = DeviceId::new(editor_dev.device_id.clone()).unwrap();
    identity
        .set_account_status(&editor_user_id, AccountStatus::Suspended, now)
        .await
        .expect("suspend editor account for parity check");

    // 2a. Conflicting expected_revision on rotate_resource_keys_with_blob_commitment MUST return
    //     409 COMMITMENT_CONFLICT (NOT 403 ACCOUNT_INACTIVE) on BOTH InMemory and Postgres!
    let next_ver = current_doc.current_key_version + 1;
    let err = key_vault
        .rotate_resource_keys_with_blob_commitment(
            &ws,
            &doc_res_id,
            BlobId::new(format!("blob_d2_rot_conf_{}", Uuid::new_v4().simple())).unwrap(),
            next_ver,
            Some(current_doc.current_key_version),
            vec![make_valid_env(&doc_res_id, next_ver)],
            false,
            None,
            false,
            Some(BlobCommitmentSubmission {
                expected_revision: Some(current_rev + 50),
                revision: current_rev + 1,
                blob_sha256: dummy_sha,
                authority_seq,
                signer_user_id: editor_user_id.clone(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: editor_device_id.clone(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                signature: [0x66u8; 64],
                pq_signature: None,
            }),
            false,
            now,
        )
        .await
        .expect_err("conflicting expected_revision with suspended signer must fail");
    assert!(
        matches!(
            err,
            ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                ..
            }
        ),
        "expected 409 COMMITMENT_CONFLICT before ACCOUNT_INACTIVE on rotate, got {err:?}"
    );

    // 2b. Non-conflicting expected_revision with suspended signer MUST return 403 ACCOUNT_INACTIVE.
    let err = key_vault
        .rotate_resource_keys_with_blob_commitment(
            &ws,
            &doc_res_id,
            BlobId::new(format!("blob_d2_rot_inact_{}", Uuid::new_v4().simple())).unwrap(),
            next_ver,
            Some(current_doc.current_key_version),
            vec![make_valid_env(&doc_res_id, next_ver)],
            false,
            None,
            false,
            Some(BlobCommitmentSubmission {
                expected_revision: Some(current_rev),
                revision: current_rev + 1,
                blob_sha256: dummy_sha,
                authority_seq,
                signer_user_id: editor_user_id.clone(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: editor_device_id.clone(),
                signature_algorithm: SigningAlgorithm::Ed25519,
                signature: [0x66u8; 64],
                pq_signature: None,
            }),
            false,
            now,
        )
        .await
        .expect_err("non-conflicting rotate with suspended signer must fail with AccountInactive");
    assert!(
        matches!(
            err,
            ServerError::AccountInactive {
                status: AccountStatus::Suspended
            }
        ),
        "expected 403 ACCOUNT_INACTIVE for valid transition with suspended signer, got {err:?}"
    );

    // 2c. Conflicting expected_revision on commit_resource_blob with suspended signer MUST return
    //     409 COMMITMENT_CONFLICT (NOT 403 ACCOUNT_INACTIVE).
    let err = key_vault
        .commit_resource_blob(CommitResourceBlobInput {
            workspace_id: ws.clone(),
            resource_id: doc_res_id.clone(),
            expected_blob_id: current_blob_id,
            expected_key_version: current_doc.current_key_version,
            expected_blob_sha256: Some(current_sha),
            expected_revision: Some(current_rev + 50),
            new_blob_id: BlobId::new(format!("blob_d2_cas_conf_{}", Uuid::new_v4().simple()))
                .unwrap(),
            new_blob_sha256: dummy_sha,
            new_revision: current_rev + 1,
            authority_seq,
            signer_user_id: editor_user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: editor_device_id.clone(),
            signature_algorithm: SigningAlgorithm::Ed25519,
            signature: [0x66u8; 64],
            pq_signature: None,
            enforce_stale_wkek: true,
            now,
        })
        .await
        .expect_err("conflicting commit_resource_blob with suspended signer must fail");
    assert!(
        matches!(
            err,
            ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                ..
            }
        ),
        "expected 409 COMMITMENT_CONFLICT before ACCOUNT_INACTIVE on commit_resource_blob, got {err:?}"
    );

    // 2d. Duplicate wrapped_dek_id on create_resource_with_workspace_wrapped_dek_and_commitment
    //     with suspended signer MUST return 409 WRAPPED_DEK_ALREADY_EXISTS (NOT 403 ACCOUNT_INACTIVE).
    let existing_dek_id = Uuid::new_v4();
    let seed_r = ResourceId::new(format!("res_d2_seed_{}", Uuid::new_v4().simple())).unwrap();
    let seed_b = BlobId::new(format!("blob_d2_seed_{}", Uuid::new_v4().simple())).unwrap();
    let _ = key_vault
        .create_resource_with_workspace_wrapped_dek_and_commitment(
            make_uncommitted_doc(&seed_r, &seed_b),
            make_valid_dek(&seed_r, 1, existing_dek_id),
            false,
            false,
            None,
            false,
        )
        .await
        .expect("seed uncommitted dek resource");

    let dup_r = ResourceId::new(format!("res_d2_dup_{}", Uuid::new_v4().simple())).unwrap();
    let dup_b = BlobId::new(format!("blob_d2_dup_{}", Uuid::new_v4().simple())).unwrap();
    let err = key_vault
        .create_resource_with_workspace_wrapped_dek_and_commitment(
            make_uncommitted_doc(&dup_r, &dup_b),
            make_valid_dek(&dup_r, 1, existing_dek_id),
            false,
            false,
            Some(BlobCommitmentSubmission {
                expected_revision: None,
                revision: 1,
                blob_sha256: dummy_sha,
                authority_seq,
                signer_user_id: editor_user_id.clone(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: editor_device_id,
                signature_algorithm: SigningAlgorithm::Ed25519,
                signature: [0x66u8; 64],
                pq_signature: None,
            }),
            false,
        )
        .await
        .expect_err("duplicate wrapped_dek_id with suspended signer must fail");
    assert!(
        matches!(
            err,
            ServerError::Conflict {
                code: "WRAPPED_DEK_ALREADY_EXISTS",
                ..
            }
        ),
        "expected 409 WRAPPED_DEK_ALREADY_EXISTS before ACCOUNT_INACTIVE, got {err:?}"
    );

    // Restore editor status cleanly.
    identity
        .set_account_status(&editor_user_id, AccountStatus::Active, now)
        .await
        .expect("restore editor account status");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn m2_iter2_parity_u64_bounds_inactive_signer_precedence_and_create_defaults() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let owner = provision_actor(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &srv.bootstrap_token,
        "iter2_owner@m2.test",
        "Iter2OwnerPass!123",
        true,
    )
    .await;
    let editor = provision_actor(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &srv.bootstrap_token,
        "iter2_editor@m2.test",
        "Iter2EditorPass!123",
        false,
    )
    .await;

    let owner_dev =
        enroll_device(&srv.client, &srv.base_url, &srv.clock, &owner, "dev_i2_own").await;
    let editor_dev =
        enroll_device(&srv.client, &srv.base_url, &srv.clock, &editor, "dev_i2_ed").await;
    register_root_and_genesis_roster(&srv.client, &srv.base_url, &srv.clock, &owner, &owner_dev)
        .await;
    register_root_and_genesis_roster(&srv.client, &srv.base_url, &srv.clock, &editor, &editor_dev)
        .await;

    let ws_id = "ws_m2_iter2_parity";
    let auth1_hash = publish_authority(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &owner,
        &owner_dev,
        ws_id,
        1,
        1,
        [0u8; 32],
        vec![(&owner, WorkspaceAuthorityRole::Owner)],
    )
    .await;
    let auth2_hash = publish_authority(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &owner,
        &owner_dev,
        ws_id,
        2,
        1,
        auth1_hash,
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&editor, WorkspaceAuthorityRole::Editor),
        ],
    )
    .await;

    let wkek_v1 = [0x77u8; 32];
    let man_blob1 = "blob_i2_man1";
    let man_sha1 = sha256_digest(b"i2-man-1");
    let (wkek_comm1, _) = build_wkek_commitment_json(
        ws_id,
        1,
        [0u8; 32],
        2,
        auth2_hash,
        &wkek_v1,
        &[&owner_dev, &editor_dev],
        &owner,
        &owner_dev,
        srv.clock.now().timestamp(),
    );
    let man_sig1 = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        1,
        man_blob1,
        man_sha1,
        [0u8; 32],
        2,
        &owner,
        &owner_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": man_blob1,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &owner_dev, &wkek_v1),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &editor_dev, &wkek_v1),
            ],
            "wkek_commitment": wkek_comm1,
            "blob_ciphertext_sha256_hex": hex::encode(man_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "manifest create failed: {body}");

    let doc_id = "res_i2_doc";
    let doc_blob1 = "blob_i2_doc1";
    let doc_sha1 = sha256_digest(b"i2-doc-1");
    let doc_sig1 = sign_blob_commitment_b64(
        ws_id,
        doc_id,
        1,
        1,
        doc_blob1,
        doc_sha1,
        [0u8; 32],
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{doc_id}/envelopes"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "current_blob_id": doc_blob1,
            "key_version": 1,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(doc_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": doc_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "doc create failed: {body}");

    verify_iter2_parity_defects_fixed(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        srv.identity.as_ref(),
        srv.key_vault.as_ref(),
        ws_id,
        doc_id,
        2,
        &owner,
        &owner_dev,
        &editor,
        &editor_dev,
    )
    .await;

    srv.verify_audit().await;
}

/// Shared Option 1 rolling-compatibility unsigned legacy CAS verification across both
/// `InMemory` and PostgreSQL backends.
#[allow(clippy::too_many_lines)]
async fn verify_option1_legacy_unsigned_cas_on_server(
    client: &Client,
    base_url: &str,
    clock: &ManualClock,
    bootstrap_token: &str,
    tag: &str,
) {
    let owner = provision_actor(
        client,
        base_url,
        clock,
        bootstrap_token,
        &format!("opt1_owner_{tag}@m4.test"),
        "Opt1OwnerPass!123",
        true,
    )
    .await;
    let editor = provision_actor(
        client,
        base_url,
        clock,
        bootstrap_token,
        &format!("opt1_editor_{tag}@m4.test"),
        "Opt1EditorPass!123",
        false,
    )
    .await;
    let viewer = provision_actor(
        client,
        base_url,
        clock,
        bootstrap_token,
        &format!("opt1_viewer_{tag}@m4.test"),
        "Opt1ViewerPass!123",
        false,
    )
    .await;

    let owner_dev = enroll_device(
        client,
        base_url,
        clock,
        &owner,
        &format!("dev_opt1_own_{tag}"),
    )
    .await;
    let editor_dev = enroll_device(
        client,
        base_url,
        clock,
        &editor,
        &format!("dev_opt1_ed_{tag}"),
    )
    .await;
    let viewer_dev = enroll_device(
        client,
        base_url,
        clock,
        &viewer,
        &format!("dev_opt1_vw_{tag}"),
    )
    .await;

    // Legacy unsigned workspace (ZERO WorkspaceAuthorityStatement rows).
    let legacy_ws = format!("ws_opt1_legacy_{tag}");
    for (actor, role) in [(&owner, "owner"), (&editor, "editor"), (&viewer, "viewer")] {
        let (st, body) = send_req(
            client,
            base_url,
            clock,
            Method::POST,
            &format!("/v1/policies/{legacy_ws}/roles"),
            Some(&owner),
            true,
            Some(&owner_dev),
            Some(json!({
                "user_id": actor.user_id,
                "role": role,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "assign role {role} failed: {body}");
    }

    // Create uncommitted legacy manifest resource (current_blob_sha256 IS NULL).
    let wkek_v1 = [0x33u8; 32];
    let man_blob1 = format!("blob_opt1_man1_{tag}");
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &format!("/v1/workspaces/{legacy_ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": man_blob1,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(&legacy_ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &owner_dev, &wkek_v1),
                wrap_envelope_json(&legacy_ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &editor_dev, &wkek_v1),
                wrap_envelope_json(&legacy_ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &viewer_dev, &wkek_v1),
            ],
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "legacy manifest create failed: {body}"
    );
    assert!(body.get("current_revision").is_none());
    assert!(body.get("current_blob_sha256_hex").is_none());

    let commit_path =
        format!("/v1/workspaces/{legacy_ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment");

    // Guard 5a: Viewer MUST be rejected with 403 even on unsigned legacy CAS.
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&viewer),
        true,
        Some(&viewer_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 1,
            "new_blob_id": format!("blob_opt1_viewer_{tag}"),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "viewer must be 403: {body}");

    // Guard 5b: Partial commitment fields MUST fail with 400 BLOB_COMMITMENT_INVALID.
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 1,
            "new_blob_id": format!("blob_opt1_partial_{tag}"),
            "new_revision": 2,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "partial must be 400: {body}");
    assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_INVALID");

    // Guard 5c: expected_blob_id / expected_key_version mismatch -> 409 COMMITMENT_CONFLICT.
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": "blob_wrong_expected",
            "expected_key_version": 1,
            "new_blob_id": format!("blob_opt1_bad_exp_{tag}"),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "bad expected_blob_id: {body}");
    assert_eq!(body["error"]["code"], "COMMITMENT_CONFLICT");

    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 99,
            "new_blob_id": format!("blob_opt1_bad_kv_{tag}"),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "bad expected_key_version: {body}");
    assert_eq!(body["error"]["code"], "COMMITMENT_CONFLICT");

    // Guard 5d: expected_revision/expected_blob_sha256_hex set on unsigned CAS -> 409 COMMITMENT_CONFLICT.
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 1,
            "expected_revision": 1,
            "new_blob_id": format!("blob_opt1_exp_rev_{tag}"),
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "expected_revision on unsigned CAS: {body}"
    );
    assert_eq!(body["error"]["code"], "COMMITMENT_CONFLICT");

    // Positive: All 5 conditions hold -> Editor succeeds (both WITH DPoP and legacy WITHOUT DPoP when require_device_pop=false).
    let man_blob2 = format!("blob_opt1_man2_{tag}");
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 1,
            "new_blob_id": man_blob2,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "unsigned legacy CAS with DPoP failed: {body}"
    );
    assert_eq!(body["current_blob_id"], man_blob2);
    assert_eq!(body["current_key_version"], 1);
    // ADR-005 §3.5.1: ALL commitment fields MUST be absent/None (NEVER Some(1)!).
    assert!(body.get("current_revision").is_none());
    assert!(body.get("current_blob_sha256_hex").is_none());
    assert!(body.get("commitment_authority_seq").is_none());

    // Story 1 DPoP ratchet: v3-only device user omitting DPoP MUST still get 401 DPOP_PROOF_MISSING.
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        None,
        Some(json!({
            "expected_blob_id": man_blob2,
            "expected_key_version": 1,
            "new_blob_id": format!("blob_opt1_v3_nodpop_{tag}"),
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "v3-only user without DPoP must be 401: {body}"
    );
    assert_eq!(body["error"]["code"], "DPOP_PROOF_MISSING");

    // Legacy v1 classical device (no Ed25519 key) without DPoP header when require_device_pop=false & unsigned workspace.
    // H-3 rejects missing DPoP with 401 BEFORE workspace RBAC, so no workspace role is needed
    // (avoiding an unintended MEMBER_ROLE_REVOKED stale-WKEK transition when Guard 3 publishes authority).
    let legacy_v1_editor = provision_actor(
        client,
        base_url,
        clock,
        bootstrap_token,
        &format!("opt1_v1_editor_{tag}@m4.test"),
        "Opt1V1EditorPass!123",
        false,
    )
    .await;
    let v1_kem = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        "/v1/devices/enroll",
        Some(&legacy_v1_editor),
        true,
        None,
        Some(json!({
            "device_id": format!("dev_opt1_v1_{tag}"),
            "label": "legacy-v1",
            "algorithm": "x25519",
            "public_key_b64": BASE64_STANDARD.encode(v1_kem.public_key().x25519.as_bytes()),
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "enroll classical v1 device failed: {body}"
    );

    // H-3: Even on legacy unsigned CAS, missing DPoP MUST fail closed with 401 DPOP_PROOF_MISSING!
    let man_blob3 = format!("blob_opt1_man3_{tag}");
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&legacy_v1_editor),
        true,
        None,
        Some(json!({
            "expected_blob_id": man_blob2,
            "expected_key_version": 1,
            "new_blob_id": man_blob3,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "unsigned legacy CAS without DPoP must fail closed with 401: {body}"
    );
    assert_eq!(body["error"]["code"], "DPOP_PROOF_MISSING");

    // With an active DPoP device, unsigned legacy CAS succeeds on an unsigned workspace.
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob2,
            "expected_key_version": 1,
            "new_blob_id": man_blob3,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "unsigned legacy CAS with active DPoP failed: {body}"
    );
    assert_eq!(body["current_blob_id"], man_blob3);
    assert!(body.get("current_revision").is_none());

    // Guard 3: Once the workspace has ANY WorkspaceAuthorityStatement, unsigned CAS MUST fail with 409 BLOB_COMMITMENT_REQUIRED!
    register_root_and_genesis_roster(client, base_url, clock, &owner, &owner_dev).await;
    register_root_and_genesis_roster(client, base_url, clock, &editor, &editor_dev).await;
    register_root_and_genesis_roster(client, base_url, clock, &viewer, &viewer_dev).await;
    let auth1_hash = publish_authority(
        client,
        base_url,
        clock,
        &owner,
        &owner_dev,
        &legacy_ws,
        1,
        2,
        [0u8; 32],
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&editor, WorkspaceAuthorityRole::Editor),
            (&viewer, WorkspaceAuthorityRole::Viewer),
        ],
    )
    .await;
    let _ = auth1_hash;

    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob3,
            "expected_key_version": 1,
            "new_blob_id": format!("blob_opt1_signed_ws_{tag}"),
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "signed workspace must reject unsigned CAS: {body}"
    );
    assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_REQUIRED");

    // Guard 4: One-way ratchet — once a resource is committed (via signed backfill), unsigned CAS MUST fail with 409 BLOB_COMMITMENT_REQUIRED.
    let man_blob4 = format!("blob_opt1_man4_{tag}");
    let man_sha4 = sha256_digest(b"opt1-backfill-manifest");
    let sig4 = sign_blob_commitment_b64(
        &legacy_ws,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        4,
        &man_blob4,
        man_sha4,
        [0u8; 32],
        1,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob3,
            "expected_key_version": 1,
            "new_blob_id": man_blob4,
            "new_blob_sha256_hex": hex::encode(man_sha4),
            "new_revision": 4,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 1,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": sig4,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "signed backfill must succeed: {body}");
    assert_eq!(body["current_revision"], 4);

    let (st, body) = send_req(
        client,
        base_url,
        clock,
        Method::POST,
        &commit_path,
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": man_blob4,
            "expected_key_version": 1,
            "new_blob_id": format!("blob_opt1_ratchet_{tag}"),
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "ratchet must block unsigned CAS: {body}"
    );
    assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_REQUIRED");
}

#[tokio::test]
async fn m4_option1_legacy_unsigned_cas_all_5_guards_in_memory() {
    // Guards 3, 4, 5 + happy path on default (both flags false).
    let srv = TestServer::spawn(ServerOpts::default()).await;
    verify_option1_legacy_unsigned_cas_on_server(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &srv.bootstrap_token,
        "mem",
    )
    .await;
    srv.verify_audit().await;

    // Guard 1 (`require_blob_commitments=true`) and Guard 2 (`require_signed_rosters=true`).
    for (label, opts) in [
        (
            "req_blob",
            ServerOpts {
                require_blob_commitments: true,
                require_signed_rosters: false,
                require_device_pop: false,
            },
        ),
        (
            "req_rosters",
            ServerOpts {
                require_blob_commitments: false,
                require_signed_rosters: true,
                require_device_pop: false,
            },
        ),
    ] {
        let s = TestServer::spawn(opts).await;
        let owner = provision_actor(
            &s.client,
            &s.base_url,
            &s.clock,
            &s.bootstrap_token,
            &format!("opt1_{label}@m4.test"),
            "Opt1FlagPass!123",
            true,
        )
        .await;
        let dev = enroll_device(&s.client, &s.base_url, &s.clock, &owner, "dev_opt1_f").await;
        let ws = format!("ws_opt1_{label}");
        let (st, body) = send_req(
            &s.client,
            &s.base_url,
            &s.clock,
            Method::POST,
            &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"),
            Some(&owner),
            true,
            Some(&dev),
            Some(json!({
                "expected_blob_id": "blob_old",
                "expected_key_version": 1,
                "new_blob_id": "blob_new",
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "{label}: unsigned CAS must fail with 409: {body}"
        );
        assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_REQUIRED");
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn m4_live_pg_option1_legacy_unsigned_cas_all_5_guards() {
    let isolated = IsolatedPgSchema::create(16).await;
    let pool = isolated.pool.clone();
    let pg_identity = PostgresIdentityStore::new(pool.clone());

    let bootstrap_token = format!("pg_opt1_boot_{}", Uuid::new_v4().simple());
    let cfg = Arc::new(make_config(ServerOpts::default(), &bootstrap_token));
    let clock = Arc::new(ManualClock::new(1_770_600_000));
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
    .unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let client = Client::new();
    let tag = format!("pg_{}", &Uuid::new_v4().simple().to_string()[..8]);

    verify_option1_legacy_unsigned_cas_on_server(
        &client,
        &base_url,
        &clock,
        &bootstrap_token,
        &tag,
    )
    .await;

    handle.abort();
    let _ = handle.await;
    drop(pool);
    isolated.cleanup().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn round1_m3_stale_wkek_commitment_gating_and_low_same_blob_id_rejected() {
    let srv = TestServer::spawn(ServerOpts::default()).await;
    let owner = provision_actor(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &srv.bootstrap_token,
        "m3_owner@veil.test",
        "M3OwnerPass!123",
        true,
    )
    .await;
    let editor = provision_actor(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &srv.bootstrap_token,
        "m3_editor@veil.test",
        "M3EditorPass!123",
        false,
    )
    .await;
    let bob = provision_actor(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &srv.bootstrap_token,
        "m3_bob@veil.test",
        "M3BobPass!123",
        false,
    )
    .await;
    let owner_dev = enroll_device(&srv.client, &srv.base_url, &srv.clock, &owner, "dev_m3_o").await;
    let editor_dev =
        enroll_device(&srv.client, &srv.base_url, &srv.clock, &editor, "dev_m3_e").await;
    let bob_dev = enroll_device(&srv.client, &srv.base_url, &srv.clock, &bob, "dev_m3_b").await;
    register_root_and_genesis_roster(&srv.client, &srv.base_url, &srv.clock, &owner, &owner_dev)
        .await;
    register_root_and_genesis_roster(&srv.client, &srv.base_url, &srv.clock, &editor, &editor_dev)
        .await;
    register_root_and_genesis_roster(&srv.client, &srv.base_url, &srv.clock, &bob, &bob_dev).await;

    let ws_id = "ws_r1_m3_stale_commitment";
    let auth1_hash = publish_authority(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &owner,
        &owner_dev,
        ws_id,
        1,
        1,
        [0u8; 32],
        vec![(&owner, WorkspaceAuthorityRole::Owner)],
    )
    .await;
    let auth2_hash = publish_authority(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &owner,
        &owner_dev,
        ws_id,
        2,
        1,
        auth1_hash,
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&editor, WorkspaceAuthorityRole::Editor),
            (&bob, WorkspaceAuthorityRole::Editor),
        ],
    )
    .await;

    // Create signed manifest (rev 1)
    let wkek1 = [0x44u8; 32];
    let man_blob1 = "blob_m3_man1";
    let man_sha1 = sha256_digest(b"m3-man-1");
    let man_sig1 = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        1,
        man_blob1,
        man_sha1,
        [0u8; 32],
        2,
        &owner,
        &owner_dev,
    );
    let (wkek_c1_json, _wkek_c1_hash) = build_wkek_commitment_json(
        ws_id,
        1,
        [0u8; 32],
        2,
        auth2_hash,
        &wkek1,
        &[&owner_dev, &editor_dev, &bob_dev],
        &owner,
        &owner_dev,
        srv.clock.now().timestamp(),
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "current_blob_id": man_blob1,
            "key_version": 1,
            "device_id": owner_dev.device_id,
            "envelopes": [
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &owner_dev, &wkek1),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &editor_dev, &wkek1),
                wrap_envelope_json(ws_id, WORKSPACE_MANIFEST_RESOURCE_ID, 1, &bob_dev, &wkek1),
            ],
            "wkek_commitment": wkek_c1_json,
            "blob_ciphertext_sha256_hex": hex::encode(man_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "manifest create failed: {body}");

    // Create 1 team-pool document and 1 restricted per-device document.
    let tp_doc = "res_m3_team_pool";
    let tp_blob1 = "blob_m3_tp1";
    let tp_sha1 = sha256_digest(b"m3-tp-1");
    let tp_sig1 = sign_blob_commitment_b64(
        ws_id,
        tp_doc,
        1,
        1,
        tp_blob1,
        tp_sha1,
        [0u8; 32],
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{tp_doc}/envelopes"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "current_blob_id": tp_blob1,
            "key_version": 1,
            "device_id": editor_dev.device_id,
            "workspace_wrapped_dek": team_pool_dek_json(1, 1),
            "blob_ciphertext_sha256_hex": hex::encode(tp_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": tp_sig1,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "team-pool doc create failed: {body}"
    );

    let rest_doc = "res_m3_restricted";
    let rest_blob1 = "blob_m3_rest1";
    let rest_sha1 = sha256_digest(b"m3-rest-1");
    let rest_dek = [0x55u8; 32];
    let rest_sig1 = sign_blob_commitment_b64(
        ws_id,
        rest_doc,
        1,
        1,
        rest_blob1,
        rest_sha1,
        [0u8; 32],
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{rest_doc}/envelopes"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "current_blob_id": rest_blob1,
            "key_version": 1,
            "device_id": editor_dev.device_id,
            "envelopes": [wrap_envelope_json(ws_id, rest_doc, 1, &editor_dev, &rest_dek)],
            "blob_ciphertext_sha256_hex": hex::encode(rest_sha1),
            "revision": 1,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": rest_sig1,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "restricted doc create failed: {body}"
    );

    // Low polish: reusing `new_blob_id == expected_blob_id` on an already-committed resource
    // MUST fail closed with `400 BLOB_COMMITMENT_INVALID`!
    let same_sha = sha256_digest(b"m3-same-blob-id");
    let same_sig = sign_blob_commitment_b64(
        ws_id,
        tp_doc,
        1,
        2,
        tp_blob1,
        same_sha,
        tp_sha1,
        2,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{tp_doc}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": tp_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(tp_sha1),
            "expected_revision": 1,
            "new_blob_id": tp_blob1,
            "new_blob_sha256_hex": hex::encode(same_sha),
            "prev_blob_sha256_hex": hex::encode(tp_sha1),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 2,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": same_sig,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "reused blob_id must return 400: {body}"
    );
    assert_eq!(body["error"]["code"], "BLOB_COMMITMENT_INVALID");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("new_blob_id"),
        "expected same-blob-id error message, got: {body}"
    );

    // Remove Bob from workspace authority (authority_seq = 3) -> marks WKEK epoch `stale`!
    let _auth3_hash = publish_authority(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        &owner,
        &owner_dev,
        ws_id,
        3,
        1,
        auth2_hash,
        vec![
            (&owner, WorkspaceAuthorityRole::Owner),
            (&editor, WorkspaceAuthorityRole::Editor),
        ],
    )
    .await;

    // M-3a: Manifest `POST .../commitment` MUST fail closed with `409 WKEK_EPOCH_STALE`!
    let man_blob2 = "blob_m3_man2_stale";
    let man_sha2 = sha256_digest(b"m3-man-2");
    let man_sig2 = sign_blob_commitment_b64(
        ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        2,
        man_blob2,
        man_sha2,
        man_sha1,
        3,
        &owner,
        &owner_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"),
        Some(&owner),
        true,
        Some(&owner_dev),
        Some(json!({
            "expected_blob_id": man_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(man_sha1),
            "expected_revision": 1,
            "new_blob_id": man_blob2,
            "new_blob_sha256_hex": hex::encode(man_sha2),
            "prev_blob_sha256_hex": hex::encode(man_sha1),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 3,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": man_sig2,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "stale manifest commit must return 409: {body}"
    );
    assert_eq!(body["error"]["code"], "WKEK_EPOCH_STALE");

    // M-3b: Team-pool document `POST .../commitment` MUST fail closed with `409 WKEK_EPOCH_STALE`!
    let tp_blob2 = "blob_m3_tp2_stale";
    let tp_sha2 = sha256_digest(b"m3-tp-2");
    let tp_sig2 = sign_blob_commitment_b64(
        ws_id,
        tp_doc,
        1,
        2,
        tp_blob2,
        tp_sha2,
        tp_sha1,
        3,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{tp_doc}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": tp_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(tp_sha1),
            "expected_revision": 1,
            "new_blob_id": tp_blob2,
            "new_blob_sha256_hex": hex::encode(tp_sha2),
            "prev_blob_sha256_hex": hex::encode(tp_sha1),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 3,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": tp_sig2,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "stale team-pool doc commit must return 409: {body}"
    );
    assert_eq!(body["error"]["code"], "WKEK_EPOCH_STALE");

    // M-3c: Restricted per-device document `POST .../commitment` MUST still succeed (independent of WKEK)!
    let rest_blob2 = "blob_m3_rest2";
    let rest_sha2 = sha256_digest(b"m3-rest-2");
    let rest_sig2 = sign_blob_commitment_b64(
        ws_id,
        rest_doc,
        1,
        2,
        rest_blob2,
        rest_sha2,
        rest_sha1,
        3,
        &editor,
        &editor_dev,
    );
    let (st, body) = send_req(
        &srv.client,
        &srv.base_url,
        &srv.clock,
        Method::POST,
        &format!("/v1/workspaces/{ws_id}/resources/{rest_doc}/commitment"),
        Some(&editor),
        true,
        Some(&editor_dev),
        Some(json!({
            "expected_blob_id": rest_blob1,
            "expected_key_version": 1,
            "expected_blob_sha256_hex": hex::encode(rest_sha1),
            "expected_revision": 1,
            "new_blob_id": rest_blob2,
            "new_blob_sha256_hex": hex::encode(rest_sha2),
            "prev_blob_sha256_hex": hex::encode(rest_sha1),
            "new_revision": 2,
            "commitment_signature_algorithm": "ed25519",
            "commitment_authority_seq": 3,
            "commitment_signer_root_generation": 1,
            "commitment_signer_roster_seq": 1,
            "commitment_signature_b64": rest_sig2,
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "restricted doc commit should not be blocked by stale WKEK: {body}"
    );
}

#[test]
fn round1_m4_openapi_documents_503_audit_anchoring_unavailable_on_all_26_gated_endpoints() {
    let spec_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/openapi/veil-server-v1.json");
    let raw = std::fs::read_to_string(&spec_path).expect("read OpenAPI spec");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse OpenAPI JSON");
    assert!(
        doc["components"]["responses"]["AuditAnchoringUnavailable"].is_object(),
        "missing components.responses.AuditAnchoringUnavailable"
    );
    let mut gated_count = 0usize;
    for (path, path_item) in doc["paths"].as_object().unwrap() {
        for (method, op) in path_item.as_object().unwrap() {
            if let Some(r503) = op.get("responses").and_then(|r| r.get("503"))
                && r503.get("$ref").and_then(serde_json::Value::as_str)
                    == Some("#/components/responses/AuditAnchoringUnavailable")
            {
                let _ = (path, method);
                gated_count += 1;
            }
        }
    }
    assert_eq!(
        gated_count, 26,
        "expected exactly 26 gated mutation operations referencing #/components/responses/AuditAnchoringUnavailable"
    );
    let ckpt_get = &doc["paths"]["/v1/admin/audit-log/checkpoint"]["get"];
    let param_names: Vec<&str> = ckpt_get["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(param_names.contains(&"limit"), "H-2: missing limit param");
    assert!(
        param_names.contains(&"checkpoints_limit"),
        "H-2: missing checkpoints_limit param"
    );
}
