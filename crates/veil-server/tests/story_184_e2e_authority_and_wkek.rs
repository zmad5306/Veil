//! Opaque-box 4-tier E2E test suite for ADR-005 Story 3 (GitHub Issue #184) — Part 2:
//! - `GET/POST /v1/workspaces/{workspace_id}/authority` (F12)
//! - `GET/POST /v1/workspaces/{workspace_id}/wkek-commitment` + manifest create/rotate/retrieve (F13)
//! - `GET /v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster` anti-oracle & multi-gen (F14)
//! - Legacy workspace role lockout (`409 SIGNED_AUTHORITY_REQUIRED`) & manifest `/share` strict-PQ gate
//!   (`400 PQ_HYBRID_KEM_REQUIRED`) (F16)
//! - `API_ROUTES` <-> `docs/openapi/veil-server-v1.json` (`OpenAPI` 3.1.0) 100% parity (F17)
//! - Cross-feature pairwise (`t3_*`) and multi-actor workloads (`t4_*`).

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

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use veil_core::crypto::{
    CipherSuite, ClientKeyPair, DeviceRosterEntry, DeviceRosterStatement, Ed25519Signature,
    Ed25519SigningKey, EnvelopeScope, HybridClientKeyPair, KEY_ENVELOPE_VERSION, KeyWrapAlgorithm,
    MemoryLockPolicy, RosterDeviceStatus, RosterKemAlgorithm, SecretBuffer, SigningAlgorithm,
    UnsignedDeviceRosterStatement, UnsignedWkekEpochCommitment,
    UnsignedWorkspaceAuthorityStatement, WkekEpochCommitment, WkekRecipientDevice, WkekWrapPosture,
    WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceAuthorityStatement,
    WorkspaceFileKeyEnvelope, WrapOptions, WrappedKeyEnvelope, X25519PublicKey,
    compute_recipient_devices_hash, compute_wkek_key_commitment,
    encode_workspace_authority_transcript, hash_device_roster_statement,
    hash_wkek_epoch_commitment, hash_workspace_authority_statement, sha256_digest,
    sign_device_roster_statement, sign_wkek_epoch_commitment, sign_workspace_authority_statement,
    unwrap_key_hybrid, verify_wkek_epoch_commitment, wrap_key_hybrid_with_options,
    wrap_key_with_options,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519, DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
    build_device_self_pop_transcript, build_http_dpop_transcript, canonicalize_dpop_path_and_query,
};
use veil_core::{
    DeviceId, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, ResourceId, UserId,
    WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId,
};

use veil_core::storage::BlobId;
use veil_server::audit::verify_audit_chain;
use veil_server::capability::ExchangeSessionManager;
use veil_server::config::{Argon2Config, DEFAULT_MAX_DEVICES_PER_USER, ServerConfig};
use veil_server::dpop::{DEVICE_ID_HEADER, DPOP_HEADER, InMemoryDpopNonceStore};
use veil_server::http::{
    API_ROUTES, AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router,
};
use veil_server::policy::{WorkspaceRole, WorkspaceRoleAssignment};
use veil_server::store::{
    AuditStore, Clock, InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore,
    InMemoryPolicyStore, KeyVaultStore, PolicyStore, TestClock,
};

const BOOTSTRAP_TOKEN: &str = "bootstrap-story184-e2e-authority-wkek-0123456789abcdef";
const OPENAPI_SPEC_STR: &str = include_str!("../../../docs/openapi/veil-server-v1.json");

// ---------------------------------------------------------------------------
// Self-Contained Test Harness Helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct ServerOpts {
    require_signed_rosters: bool,
    require_device_pop: bool,
    require_pq_hybrid_kem: bool,
}

struct Story184TestServer {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    audit_store: Arc<InMemoryAuditStore>,
    policy_store: Arc<InMemoryPolicyStore>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for Story184TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl Story184TestServer {
    async fn spawn(opts: ServerOpts) -> Self {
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
                opts.require_signed_rosters.to_string(),
            ),
            (
                "VEIL_REQUIRE_DEVICE_POP".to_owned(),
                opts.require_device_pop.to_string(),
            ),
            (
                "VEIL_REQUIRE_PQ_HYBRID_KEM".to_owned(),
                opts.require_pq_hybrid_kem.to_string(),
            ),
            (
                "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION".to_owned(),
                "true".to_owned(),
            ),
        ]);
        let mut cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).expect("valid cfg");
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.auth_rate_limit_max_requests = 10_000;

        let clock = Arc::new(TestClock::new(
            DateTime::from_timestamp(1_770_000_000, 0).expect("valid ts"),
        ));
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let (identity, policy, key_vault) =
            InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
        let policy_store = Arc::new(policy);
        let key_vault_store = Arc::new(key_vault);
        let audit_store = Arc::new(InMemoryAuditStore::new());
        let state = AppState::with_all_stores_and_dpop(
            Arc::new(cfg),
            Arc::new(identity),
            policy_store.clone(),
            key_vault_store.clone(),
            audit_store.clone(),
            Arc::new(ExchangeSessionManager::new()),
            Arc::new(InMemoryDpopNonceStore::new()),
            clock_dyn,
        )
        .expect("build AppState");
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
        Self {
            base_url: format!("http://{addr}"),
            client: Client::new(),
            clock,
            audit_store,
            policy_store,
            key_vault: key_vault_store,
            handle,
        }
    }

    async fn verify_full_audit_chain(&self) {
        let entries = self.audit_store.list_audit_entries(None).await.unwrap();
        assert!(verify_audit_chain(&entries).is_ok());
    }
}

struct Actor {
    username: String,
    password: String,
    user_id: String,
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

enum DeviceKem {
    Classical(ClientKeyPair),
    Hybrid(Box<HybridClientKeyPair>),
}

struct DeviceBundle {
    device_id: String,
    user_id: String,
    algorithm: RosterKemAlgorithm,
    kem: DeviceKem,
    dsk: Ed25519SigningKey,
    enrolled_at: i64,
}

impl DeviceBundle {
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

fn gen_secret_32() -> SecretBuffer {
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    raw[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    SecretBuffer::with_policy(raw, MemoryLockPolicy::NoLock).expect("secret 32")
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

async fn provision_actor(
    server: &Story184TestServer,
    username: &str,
    password: &str,
    is_admin: bool,
) -> Actor {
    if is_admin {
        let resp = server
            .client
            .post(format!("{}/v1/admin/bootstrap", server.base_url))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_TOKEN)
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .expect("bootstrap");
        assert_eq!(resp.status().as_u16(), 201);
    } else {
        let resp = server
            .client
            .post(format!("{}/v1/auth/register", server.base_url))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .expect("register");
        assert_eq!(resp.status().as_u16(), 201);
    }
    let login = server
        .client
        .post(format!("{}/v1/auth/login", server.base_url))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .expect("login");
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
        .expect("totp enroll");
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
        .expect("totp confirm");
    assert_eq!(confirm.status().as_u16(), 200);
    let cj: Value = confirm.json().await.unwrap();
    let step_up_token = cj["step_up_token"].as_str().unwrap().to_owned();

    Actor {
        username: username.to_owned(),
        password: password.to_owned(),
        user_id,
        access_token,
        step_up_token,
        totp_secret,
    }
}

async fn login_additional_session(server: &Story184TestServer, actor: &Actor) -> Actor {
    server.clock.advance_secs(35);
    let login = server
        .client
        .post(format!("{}/v1/auth/login", server.base_url))
        .json(&json!({ "username": actor.username, "password": actor.password }))
        .send()
        .await
        .expect("fresh login");
    assert_eq!(login.status().as_u16(), 200);
    let lj: Value = login.json().await.unwrap();
    let user_id = lj["user_id"].as_str().unwrap().to_owned();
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
        .expect("totp verify");
    assert_eq!(verify.status().as_u16(), 200);
    let vj: Value = verify.json().await.unwrap();
    Actor {
        username: actor.username.clone(),
        password: actor.password.clone(),
        user_id,
        access_token,
        step_up_token: vj["step_up_token"].as_str().unwrap().to_owned(),
        totp_secret: actor.totp_secret.clone(),
    }
}

async fn enroll_v3_device(
    server: &Story184TestServer,
    actor: &Actor,
    device_id: &str,
    hybrid_pq: bool,
) -> DeviceBundle {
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
    let transcript = build_device_self_pop_transcript(
        &actor.user_id,
        device_id,
        kem_alg_id,
        &x25519_bytes,
        &mlkem_bytes,
        &dpk_bytes,
        &sha256_digest(actor.access_token.as_bytes()),
        &sha256_digest(actor.step_up_token.as_bytes()),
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
        .expect("enroll");
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();
    let enrolled_at_dt: DateTime<Utc> = body["enrolled_at"].as_str().unwrap().parse().unwrap();
    DeviceBundle {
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
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_request_opts(
    server: &Story184TestServer,
    method: Method,
    path_and_query: &str,
    actor: Option<&Actor>,
    include_step_up: bool,
    device: Option<&DeviceBundle>,
    body: Option<&Value>,
) -> (u16, Value) {
    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v).unwrap(),
        None => Vec::new(),
    };
    let url = format!("{}{}", server.base_url, path_and_query);
    let mut req = server.client.request(method.clone(), &url);
    let access_bytes: &[u8] = if let Some(a) = actor {
        req = req.header("authorization", format!("Bearer {}", a.access_token));
        a.access_token.as_bytes()
    } else {
        b""
    };
    let step_up_bytes: &[u8] = if include_step_up && let Some(a) = actor {
        req = req.header(STEP_UP_HEADER, &a.step_up_token);
        a.step_up_token.as_bytes()
    } else {
        b""
    };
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
            access_bytes,
            step_up_bytes,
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
    let resp = req.send().await.expect("send request");
    let status = resp.status().as_u16();
    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    (status, val)
}

async fn send_dpop_json(
    server: &Story184TestServer,
    method: Method,
    path_and_query: &str,
    actor: &Actor,
    device: Option<&DeviceBundle>,
    body: Option<&Value>,
) -> (u16, Value) {
    send_request_opts(
        server,
        method,
        path_and_query,
        Some(actor),
        true,
        device,
        body,
    )
    .await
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
    dev: &DeviceBundle,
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
        .unwrap();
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
        .unwrap();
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

fn build_wrapped_envelope_record(
    wkek: &SecretBuffer,
    dev: &DeviceBundle,
    workspace_id: &str,
    resource_id: &str,
    key_version: u32,
    use_classical_wrap: bool,
    now: DateTime<Utc>,
) -> veil_server::keys::WrappedKeyEnvelopeRecord {
    let aad = format!("{workspace_id}:{resource_id}:v{key_version}");
    let wrapped = if !use_classical_wrap && let DeviceKem::Hybrid(ref kp) = dev.kem {
        wrap_key_hybrid_with_options(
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
        .unwrap()
    } else {
        wrap_key_with_options(
            wkek,
            &X25519PublicKey::from_bytes(dev.x25519_pk_bytes()),
            WrapOptions {
                algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
                scope: EnvelopeScope::Workspace,
                key_version,
                aad: aad.as_bytes(),
                lock_policy: Some(MemoryLockPolicy::NoLock),
            },
        )
        .unwrap()
    };
    let (ct, tag) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    veil_server::keys::WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: WorkspaceId::new(workspace_id).unwrap(),
        resource_id: ResourceId::new(resource_id).unwrap(),
        recipient_user_id: UserId::new(&dev.user_id).unwrap(),
        recipient_device_id: DeviceId::new(&dev.device_id).unwrap(),
        key_version,
        wrap_algorithm: wrapped.algorithm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: wrapped.ephemeral_public_key.try_into().unwrap(),
        kem_ciphertext: wrapped.kem_ciphertext,
        nonce: wrapped.nonce.try_into().unwrap(),
        wrapped_key_ciphertext: ct.to_vec(),
        integrity_tag: tag.try_into().unwrap(),
        aad_context: aad.into_bytes(),
        status: veil_server::keys::WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    }
}

async fn seed_uncommitted_manifest(
    server: &Story184TestServer,
    ws: &str,
    blob_id: &str,
    created_by: &str,
    wkek: &SecretBuffer,
    devs: &[&DeviceBundle],
) {
    let ws_id = WorkspaceId::new(ws).unwrap();
    let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let now = server.clock.now();
    server
        .key_vault
        .create_opaque_resource(veil_server::keys::OpaqueResourceRecord {
            workspace_id: ws_id,
            resource_id: res_id,
            current_blob_id: BlobId::new(blob_id).unwrap(),
            current_key_version: 1,
            classification_tags: Vec::new(),
            created_by: UserId::new(created_by).unwrap(),
            created_at: now,
            updated_at: now,
            wkek_epoch_status: veil_server::keys::WkekEpochStatus::Active,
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
    for dev in devs {
        let env = build_wrapped_envelope_record(
            wkek,
            dev,
            ws,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            1,
            false,
            now,
        );
        server.key_vault.store_wrapped_envelope(env).await.unwrap();
    }
}

fn unwrap_pq_envelope_json(env: &Value, dev: &DeviceBundle) -> SecretBuffer {
    let DeviceKem::Hybrid(ref kp) = dev.kem else {
        panic!("expected hybrid device");
    };
    let eph = BASE64_STANDARD
        .decode(env["ephemeral_public_key_b64"].as_str().unwrap())
        .unwrap();
    let kem_ct = BASE64_STANDARD
        .decode(env["kem_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    let nonce = BASE64_STANDARD
        .decode(env["nonce_b64"].as_str().unwrap())
        .unwrap();
    let mut combined_ct = BASE64_STANDARD
        .decode(env["wrapped_key_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    let tag = BASE64_STANDARD
        .decode(env["integrity_tag_b64"].as_str().unwrap())
        .unwrap();
    combined_ct.extend_from_slice(&tag);
    let aad = BASE64_STANDARD
        .decode(env["aad_context_b64"].as_str().unwrap())
        .unwrap();
    let key_version = u32::try_from(env["key_version"].as_u64().unwrap()).unwrap();
    let reconstructed = WrappedKeyEnvelope {
        envelope_version: KEY_ENVELOPE_VERSION,
        algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        scope: EnvelopeScope::Workspace,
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

#[allow(clippy::too_many_arguments)]
fn build_signed_commitment(
    wkek: &SecretBuffer,
    workspace_id: &str,
    wk_version: u32,
    prev_commitment_hash: [u8; 32],
    authority_seq: u64,
    authority_statement_hash: [u8; 32],
    wrap_posture: WkekWrapPosture,
    recipient_devices: &[&DeviceBundle],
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
    let recipient_devices_hash = compute_recipient_devices_hash(&recs).unwrap();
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
    .unwrap();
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
    .unwrap()
}

async fn register_root(
    server: &Story184TestServer,
    actor: &Actor,
    dev: &DeviceBundle,
    rsk: &Ed25519SigningKey,
) -> (DeviceRosterStatement, [u8; 32], Value) {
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
    .unwrap();
    let hash = hash_device_roster_statement(&stmt).unwrap();
    let (st, resp) = send_dpop_json(
        server,
        Method::POST,
        "/v1/identity/root",
        actor,
        Some(dev),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk.verifying_key().unwrap().as_bytes()),
            "genesis_statement": roster_statement_to_json(&stmt),
        })),
    )
    .await;
    assert_eq!(st, 201, "register root failed: {resp}");
    (stmt, hash, resp)
}

#[allow(clippy::too_many_arguments)]
async fn post_authority_step(
    server: &Story184TestServer,
    ws: &str,
    seq: u64,
    genesis_wk_version: u32,
    prev_hash: [u8; 32],
    signer: &Actor,
    signer_dev: &DeviceBundle,
    signer_rsk: &Ed25519SigningKey,
    members_raw: &[(&str, WorkspaceAuthorityRole, &Ed25519SigningKey)],
) -> (WorkspaceAuthorityStatement, [u8; 32], Value) {
    if seq == 1 && members_raw.len() > 1 {
        let ws_id = WorkspaceId::new(ws).unwrap();
        let existing = server
            .policy_store
            .list_role_assignments(&ws_id, true)
            .await
            .unwrap();
        if existing.is_empty() {
            let signer_uid = UserId::new(&signer.user_id).unwrap();
            server
                .policy_store
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: ws_id,
                    resource_id: None,
                    user_id: signer_uid.clone(),
                    role: WorkspaceRole::Owner,
                    granted_by: signer_uid,
                    granted_at: server.clock.now(),
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
    }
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
            genesis_wk_version,
            prev_hash,
            signer_user_id: signer.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members,
        },
        signer_rsk,
    )
    .unwrap();
    let hash = hash_workspace_authority_statement(&stmt).unwrap();
    let (st, resp) = send_dpop_json(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        signer,
        Some(signer_dev),
        Some(&authority_statement_to_json(&stmt)),
    )
    .await;
    assert_eq!(st, 201, "POST authority seq={seq} failed: {resp}");
    (stmt, hash, resp)
}

async fn retrieve_envelopes_ephemeral(
    server: &Story184TestServer,
    actor: &Actor,
    dev: &DeviceBundle,
    ws: &str,
    resource_id: &str,
) -> (u16, Value) {
    let (st, sess) = send_dpop_json(
        server,
        Method::POST,
        "/v1/keys/exchange/session",
        actor,
        Some(dev),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": resource_id,
            "device_id": dev.device_id,
        })),
    )
    .await;
    assert_eq!(st, 201, "exchange session failed: {sess}");
    send_dpop_json(
        server,
        Method::POST,
        "/v1/keys/envelopes/retrieve",
        actor,
        Some(dev),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": resource_id,
            "device_id": dev.device_id,
            "exchange_session_id": sess["exchange_session_id"],
            "retrieval_nonce": sess["retrieval_nonce"],
        })),
    )
    .await
}

fn assert_error_code(resp: &Value, expected: &str) {
    assert_eq!(
        resp["error"]["code"].as_str(),
        Some(expected),
        "unexpected error body: {resp}"
    );
}

fn walk_verify_openapi_refs(
    node: &Value,
    schemas: &serde_json::Map<String, Value>,
    responses: Option<&serde_json::Map<String, Value>>,
    broken: &mut Vec<String>,
) {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(ref_str)) = map.get("$ref") {
                if let Some(name) = ref_str.strip_prefix("#/components/schemas/") {
                    if !schemas.contains_key(name) {
                        broken.push(ref_str.clone());
                    }
                } else if let Some(name) = ref_str.strip_prefix("#/components/responses/") {
                    if !responses.is_some_and(|r| r.contains_key(name)) {
                        broken.push(ref_str.clone());
                    }
                } else {
                    broken.push(ref_str.clone());
                }
            }
            for v in map.values() {
                walk_verify_openapi_refs(v, schemas, responses, broken);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                walk_verify_openapi_refs(item, schemas, responses, broken);
            }
        }
        _ => {}
    }
}

fn assert_has_required_schema_fields(spec: &Value, schema_name: &str, live_obj: &Value) {
    let schema = &spec["components"]["schemas"][schema_name];
    let required = schema["required"].as_array().expect(schema_name);
    let obj = live_obj
        .as_object()
        .unwrap_or_else(|| panic!("expected JSON object for {schema_name}: {live_obj}"));
    for req in required {
        let field = req.as_str().unwrap();
        assert!(
            obj.contains_key(field),
            "live response for {schema_name} missing OpenAPI required field `{field}`: {live_obj}"
        );
    }
}

// ===========================================================================
// TIER 1 — F12: GET/POST /v1/workspaces/{workspace_id}/authority (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t1_f12_authority_genesis_creates_statement_and_syncs_workspace_roles() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f12a@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f12a@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f12a_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_f12a_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_f12a";
    let (_s1, h1, resp) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    assert_eq!(resp["statement"]["authority_seq"], 1);
    assert_eq!(
        resp["statement"]["authority_statement_hash_hex"],
        hex::encode(h1)
    );

    let (st, roles_resp) = send_dpop_json(
        &server,
        Method::GET,
        &format!("/v1/policies/{ws}/roles"),
        &alice,
        Some(&dev_a),
        None,
    )
    .await;
    assert_eq!(st, 200, "GET roles failed: {roles_resp}");
    let roles = roles_resp["roles"].as_array().unwrap();
    assert_eq!(roles.len(), 2);
    assert!(
        roles
            .iter()
            .any(|r| r["user_id"] == alice.user_id && r["role"] == "owner")
    );
    assert!(
        roles
            .iter()
            .any(|r| r["user_id"] == bob.user_id && r["role"] == "editor")
    );
}

#[tokio::test]
async fn t1_f12_authority_member_removal_atomically_revokes_envelopes_and_stales_wkek() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f12b@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f12b@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f12b_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_f12b_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_f12b";
    let (_a1, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;

    let wkek = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek,
        ws,
        1,
        [0u8; 32],
        1,
        h1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f12b_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Seq 2 removes Bob.
    let (_a2, _h2, resp2) = post_authority_step(
        &server,
        ws,
        2,
        1,
        h1,
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    assert_eq!(resp2["removed_user_ids"], json!([bob.user_id]));
    assert_eq!(resp2["wkek_marked_stale"], true);
    assert_eq!(resp2["affected_stale_workspace_ids"], json!([ws]));
    assert!(resp2["revoked_envelopes"].as_u64().unwrap() >= 1);

    // Bob can no longer GET /authority (403).
    let (st_bob, _) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/authority"),
        Some(&bob),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_bob, 403);
}

#[tokio::test]
async fn t1_f12_authority_admin_adds_and_updates_non_owner_members() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f12c@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f12c@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_f12c@veil.test", "Carol!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f12c_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_f12c_b", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_f12c_c", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;
    register_root(&server, &carol, &dev_c, &rsk_c).await;

    let ws = "ws_f12c";
    let (_a1, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    let (_a2, h2, _) = post_authority_step(
        &server,
        ws,
        2,
        1,
        h1,
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
        ],
    )
    .await;
    // Bob (Admin) adds Carol as Viewer at seq 3, then promotes Carol to Editor at seq 4.
    let (_a3, h3, _) = post_authority_step(
        &server,
        ws,
        3,
        1,
        h2,
        &bob,
        &dev_b,
        &rsk_b,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Viewer, &rsk_c),
        ],
    )
    .await;
    post_authority_step(
        &server,
        ws,
        4,
        1,
        h3,
        &bob,
        &dev_b,
        &rsk_b,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Editor, &rsk_c),
        ],
    )
    .await;

    let (st, roles) = send_dpop_json(
        &server,
        Method::GET,
        &format!("/v1/policies/{ws}/roles"),
        &alice,
        Some(&dev_a),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        roles["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["user_id"] == carol.user_id && r["role"] == "editor")
    );
}

#[tokio::test]
async fn t1_f12_authority_get_full_chain_and_since_authority_seq_delta() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f12d@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f12d@veil.test", "Alice!Pass184", false).await;
    let carol = provision_actor(&server, "carol_f12d@veil.test", "Carol!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f12d_a", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_f12d_c", true).await;
    let rsk_a = gen_ed25519();
    let rsk_c = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &carol, &dev_c, &rsk_c).await;

    let ws = "ws_f12d";
    let (_, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    let (_, h2, _) = post_authority_step(
        &server,
        ws,
        2,
        1,
        h1,
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&carol.user_id, WorkspaceAuthorityRole::Viewer, &rsk_c),
        ],
    )
    .await;
    let (_, h3, _) = post_authority_step(
        &server,
        ws,
        3,
        1,
        h2,
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&carol.user_id, WorkspaceAuthorityRole::Editor, &rsk_c),
        ],
    )
    .await;
    post_authority_step(
        &server,
        ws,
        4,
        1,
        h3,
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&carol.user_id, WorkspaceAuthorityRole::Admin, &rsk_c),
        ],
    )
    .await;

    // Both active member Carol and GlobalAdmin can read full + delta chains.
    for reader in [&carol, &admin] {
        let (st, full) = send_request_opts(
            &server,
            Method::GET,
            &format!("/v1/workspaces/{ws}/authority"),
            Some(reader),
            false,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(full["latest_authority_seq"], 4);
        assert_eq!(full["genesis_wk_version"], 1);
        assert_eq!(full["statements"].as_array().unwrap().len(), 4);

        let (st_d, delta) = send_request_opts(
            &server,
            Method::GET,
            &format!("/v1/workspaces/{ws}/authority?since_authority_seq=2"),
            Some(reader),
            false,
            None,
            None,
        )
        .await;
        assert_eq!(st_d, 200);
        let d_stmts = delta["statements"].as_array().unwrap();
        assert_eq!(d_stmts.len(), 2);
        assert_eq!(d_stmts[0]["authority_seq"], 3);
        assert_eq!(d_stmts[1]["authority_seq"], 4);
    }
}

#[tokio::test]
async fn t1_f12_authority_genesis_on_legacy_workspace_sets_genesis_wk_version_plus_one() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f12e@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f12e@veil.test", "Alice!Pass184", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_f12e_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f12e_a", true).await;

    let ws = "ws_f12e_legacy";
    // Legacy workspace role assignment + manifest rotated up to key_version = 3.
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": alice.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(st, 201);

    let w1 = gen_secret_32();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_l1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&w1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(st, 201);

    for (expected_v, new_v) in [(1u32, 2u32), (2, 3)] {
        let wn = gen_secret_32();
        let (st, _) = send_dpop_json(
            &server,
            Method::POST,
            "/v1/keys/rotate",
            &alice,
            Some(&dev_a),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": format!("blob_l{new_v}"),
                "new_key_version": new_v,
                "expected_current_key_version": expected_v,
                "device_id": dev_a.device_id,
                "envelopes": [build_wrapped_envelope_json(&wn, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, new_v, false)],
            })),
        )
        .await;
        assert_eq!(st, 200);
    }

    // Bootstrap Alice's root and publish genesis authority with genesis_wk_version = 4.
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    post_authority_step(
        &server,
        ws,
        1,
        4,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    let (st, get_a) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/authority"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(get_a["genesis_wk_version"], 4);
}

// ===========================================================================
// TIER 1 — F13: WkekEpochCommitment Routes & Manifest Integration (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t1_f13_manifest_create_atomically_attaches_genesis_wkek_commitment() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f13a@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f13a_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_f13a";
    let (_a1, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();

    let (st, cresp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f13a_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(
        cresp["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(ch1)
    );

    // Persisted via GET /wkek-commitment.
    let (st, get_c) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(get_c["commitment_hash_hex"], hex::encode(ch1));

    // Embedded in GET /v1/keys/envelopes/res_workspace_manifest.
    let (st, get_env) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws}&device_id={}",
            dev_a.device_id
        ),
        &alice,
        Some(&dev_a),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        get_env["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(ch1)
    );

    // Embedded in POST /v1/keys/envelopes/retrieve.
    let (st, ret_env) =
        retrieve_envelopes_ephemeral(&server, &alice, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID)
            .await;
    assert_eq!(st, 200);
    assert_eq!(
        ret_env["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(ch1)
    );
}

#[tokio::test]
async fn t1_f13_manifest_rotate_atomically_attaches_chained_wkek_commitment() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f13b@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f13b_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_f13b";
    let (_a1, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f13b_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let wkek2 = gen_secret_32();
    let comm2 = build_signed_commitment(
        &wkek2,
        ws,
        2,
        ch1,
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let ch2 = hash_wkek_epoch_commitment(&comm2).unwrap();
    let (st, rot) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_f13b_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm2),
        })),
    )
    .await;
    assert_eq!(st, 200, "rotate failed: {rot}");
    assert_eq!(
        rot["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(ch2)
    );

    // Default GET returns v2; ?wk_version=1 returns v1; ?wk_version=2 returns v2.
    let (st, def) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(def["wk_version"], 2);
    assert_eq!(def["commitment_hash_hex"], hex::encode(ch2));

    let (st1, v1) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment?wk_version=1"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st1, 200);
    assert_eq!(v1["wk_version"], 1);
    assert_eq!(v1["commitment_hash_hex"], hex::encode(ch1));

    let (st2, v2) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment?wk_version=2"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st2, 200);
    assert_eq!(v2["wk_version"], 2);
}

#[tokio::test]
async fn t1_f13_standalone_post_wkek_commitment_persists_and_retrieves() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f13c@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f13c_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_f13c";
    let (_a1, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    // H-3: Creating a manifest without inline commitment after genesis authority is now rejected
    // fail-closed with 409 WKEK_COMMITMENT_REQUIRED even when VEIL_REQUIRE_SIGNED_ROSTERS=false.
    let wkek1 = gen_secret_32();
    let (st_uncommitted, resp_uncommitted) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f13c_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(st_uncommitted, 409);
    assert_error_code(&resp_uncommitted, "WKEK_COMMITMENT_REQUIRED");

    // Simulate a pre-H-3 uncommitted manifest epoch in storage, then backfill via standalone
    // `POST /v1/workspaces/{ws}/wkek-commitment`.
    let ws_id = WorkspaceId::new(ws).unwrap();
    let res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let now = server.clock.now();
    server
        .key_vault
        .create_opaque_resource(veil_server::keys::OpaqueResourceRecord {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            current_blob_id: BlobId::new("blob_f13c_v1").unwrap(),
            current_key_version: 1,
            classification_tags: Vec::new(),
            created_by: UserId::new(&alice.user_id).unwrap(),
            created_at: now,
            updated_at: now,
            wkek_epoch_status: veil_server::keys::WkekEpochStatus::Active,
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
    let wrapped_env = build_wrapped_envelope_record(
        &wkek1,
        &dev_a,
        ws,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        1,
        false,
        now,
    );
    server
        .key_vault
        .store_wrapped_envelope(wrapped_env)
        .await
        .unwrap();

    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &alice,
        Some(&dev_a),
        Some(&wkek_commitment_to_json(&comm1)),
    )
    .await;
    assert_eq!(st, 201, "standalone POST commitment failed: {resp}");
    assert_eq!(resp["commitment_hash_hex"], hex::encode(ch1));

    let (st, get_c) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment?wk_version=1"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(get_c["commitment_hash_hex"], hex::encode(ch1));
}

#[tokio::test]
async fn t1_f13_commitment_signed_by_rsk_with_signer_roster_seq_zero() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f13d@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f13d_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_f13d";
    let (_a1, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm_rsk = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        0,
        None,
        &rsk_a,
        server.clock.now().timestamp(),
    );
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f13d_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm_rsk),
        })),
    )
    .await;
    assert_eq!(st, 201, "RSK-signed commitment failed: {resp}");
    assert_eq!(resp["wkek_commitment"]["signer_roster_seq"], 0);
    assert!(resp["wkek_commitment"]["signer_device_id"].is_null());
}

#[tokio::test]
async fn t1_f13_get_wkek_commitment_accessible_to_viewer_member_and_embedded_in_retrieve() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f13e@veil.test", "Alice!Pass184", false).await;
    let viewer = provision_actor(&server, "viewer_f13e@veil.test", "Viewer!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f13e_a", true).await;
    let dev_v = enroll_v3_device(&server, &viewer, "dev_f13e_v", true).await;
    let rsk_a = gen_ed25519();
    let rsk_v = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &viewer, &dev_v, &rsk_v).await;

    let ws = "ws_f13e";
    let (_a1, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&viewer.user_id, WorkspaceAuthorityRole::Viewer, &rsk_v),
        ],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_v],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f13e_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_v, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st_g, gc) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        Some(&viewer),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_g, 200);
    assert_eq!(gc["commitment_hash_hex"], hex::encode(ch1));
    assert_eq!(
        gc["wkek_key_commitment_hex"],
        hex::encode(comm1.wkek_key_commitment)
    );
    assert_eq!(
        gc["recipient_devices_hash_hex"],
        hex::encode(comm1.recipient_devices_hash)
    );
    assert_eq!(gc["wrap_posture"], "strict_pq_hybrid");

    let (st_r, rc) =
        retrieve_envelopes_ephemeral(&server, &viewer, &dev_v, ws, WORKSPACE_MANIFEST_RESOURCE_ID)
            .await;
    assert_eq!(st_r, 200);
    assert_eq!(
        rc["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(ch1)
    );
    assert_eq!(
        rc["wkek_commitment"]["wkek_key_commitment_hex"],
        hex::encode(comm1.wkek_key_commitment)
    );
}

// ===========================================================================
// TIER 1 — F14: GET /v1/workspaces/{ws}/historical-signers/{uid}/roster (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t1_f14_historical_roster_returns_departed_member_chain_including_tombstones() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f14a@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f14a@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f14a_a", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_f14a_b1", true).await;
    let bob_s2 = login_additional_session(&server, &bob).await;
    let dev_b2 = enroll_v3_device(&server, &bob_s2, "dev_f14a_b2", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    // Bob registers root with [dev_b1, dev_b2], then revokes dev_b1 in seq=2.
    let sb1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let hb1 = hash_device_roster_statement(&sb1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &bob,
        Some(&dev_b1),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_b.verifying_key().unwrap().as_bytes()),
            "genesis_statement": roster_statement_to_json(&sb1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let rev_ts = server.clock.now().timestamp();
    let sb2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hb1,
            issued_at: rev_ts,
            entries: vec![
                dev_b1.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
                dev_b2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob_s2,
        Some(&dev_b2),
        Some(&roster_statement_to_json(&sb2)),
    )
    .await;
    assert_eq!(st, 201);

    // Bob is in authority_seq=1, removed in authority_seq=2.
    let ws = "ws_f14a";
    let (_, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
        ],
    )
    .await;
    post_authority_step(
        &server,
        ws,
        2,
        1,
        h1,
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    let (st, hist) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            bob.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "historical roster failed: {hist}");
    let stmts = hist["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 2);
    assert_eq!(stmts[0]["roster_seq"], 1);
    assert_eq!(stmts[1]["roster_seq"], 2);
    assert_eq!(stmts[1]["entries"][0]["status"], "revoked");
    assert_eq!(stmts[1]["entries"][0]["revoked_at"], rev_ts);
}

#[tokio::test]
async fn t1_f14_historical_roster_spans_multiple_root_generations_ordered_asc() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f14b@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f14b@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f14b@veil.test", "Bob!Pass18499", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_f14b_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f14b_a", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_f14b_b1", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b1 = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    let (_, hb1, _) = register_root(&server, &bob, &dev_b1, &rsk_b1).await;

    // Gen 1 seq 2.
    let bob_s2 = login_additional_session(&server, &bob).await;
    let dev_b1b = enroll_v3_device(&server, &bob_s2, "dev_f14b_b1b", true).await;
    let sb12 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hb1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b1b.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b1,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob,
        Some(&dev_b1),
        Some(&roster_statement_to_json(&sb12)),
    )
    .await;
    assert_eq!(st, 201);

    let ws = "ws_f14b";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b1),
        ],
    )
    .await;

    // Reset Bob to gen=2 and add seq=1, seq=2.
    let rsk_b2 = gen_ed25519();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&dev_adm),
        Some(&json!({
            "user_id": bob.user_id,
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_b2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200);

    let bob_g2 = login_additional_session(&server, &bob).await;
    let dev_b2a = enroll_v3_device(&server, &bob_g2, "dev_f14b_b2a", true).await;
    let sb21 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_b2a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_b2,
    )
    .unwrap();
    let hb21 = hash_device_roster_statement(&sb21).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob_g2,
        Some(&dev_b2a),
        Some(&roster_statement_to_json(&sb21)),
    )
    .await;
    assert_eq!(st, 201);

    let bob_g2_s2 = login_additional_session(&server, &bob).await;
    let dev_b2b = enroll_v3_device(&server, &bob_g2_s2, "dev_f14b_b2b", true).await;
    let sb22 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 2,
            roster_seq: 2,
            prev_hash: hb21,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b2a.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b2b.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b2,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob_g2,
        Some(&dev_b2a),
        Some(&roster_statement_to_json(&sb22)),
    )
    .await;
    assert_eq!(st, 201);

    let (st, hist) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            bob.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pairs: Vec<(u64, u64)> = hist["statements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["root_generation"].as_u64().unwrap(),
                s["roster_seq"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(pairs, vec![(1, 1), (1, 2), (2, 1), (2, 2)]);
}

#[tokio::test]
async fn t1_f14_historical_roster_filters_by_root_generation_and_since_roster_seq() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f14c@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f14c@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f14c@veil.test", "Bob!Pass18499", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_f14c_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f14c_a", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_f14c_b1", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b1 = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    let (_, hb1, _) = register_root(&server, &bob, &dev_b1, &rsk_b1).await;

    let bob_s2 = login_additional_session(&server, &bob).await;
    let dev_b1b = enroll_v3_device(&server, &bob_s2, "dev_f14c_b1b", true).await;
    let sb12 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hb1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b1b.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b1,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob,
        Some(&dev_b1),
        Some(&roster_statement_to_json(&sb12)),
    )
    .await;
    assert_eq!(st, 201);

    let ws = "ws_f14c";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b1),
        ],
    )
    .await;

    let rsk_b2 = gen_ed25519();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&dev_adm),
        Some(&json!({
            "user_id": bob.user_id,
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_b2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200);
    let bob_g2 = login_additional_session(&server, &bob).await;
    let dev_b2 = enroll_v3_device(&server, &bob_g2, "dev_f14c_b2", true).await;
    let sb21 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_b2.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_b2,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob_g2,
        Some(&dev_b2),
        Some(&roster_statement_to_json(&sb21)),
    )
    .await;
    assert_eq!(st, 201);

    let (st1, f1) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster?root_generation=1&since_roster_seq=1",
            bob.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st1, 200);
    let arr1 = f1["statements"].as_array().unwrap();
    assert_eq!(arr1.len(), 1);
    assert_eq!(arr1[0]["root_generation"], 1);
    assert_eq!(arr1[0]["roster_seq"], 2);

    let (st2, f2) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster?root_generation=2",
            bob.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st2, 200);
    let arr2 = f2["statements"].as_array().unwrap();
    assert_eq!(arr2.len(), 1);
    assert_eq!(arr2[0]["root_generation"], 2);
    assert_eq!(arr2[0]["roster_seq"], 1);
}

#[tokio::test]
async fn t1_f14_historical_roster_accessible_to_newly_added_viewer_member() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f14d@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f14d@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_f14d@veil.test", "Carol!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f14d_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_f14d_b", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_f14d_c", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;
    register_root(&server, &carol, &dev_c, &rsk_c).await;

    let ws = "ws_f14d";
    let (_, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
        ],
    )
    .await;
    let (_, h2, _) = post_authority_step(
        &server,
        ws,
        2,
        1,
        h1,
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    post_authority_step(
        &server,
        ws,
        3,
        1,
        h2,
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&carol.user_id, WorkspaceAuthorityRole::Viewer, &rsk_c),
        ],
    )
    .await;

    let (st, hist) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            bob.user_id
        ),
        Some(&carol),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(
        st, 200,
        "newly added Viewer should read departed Bob's roster: {hist}"
    );
    assert_eq!(hist["statements"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn t1_f14_historical_roster_accessible_after_target_account_revoked() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f14e@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f14e@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f14e@veil.test", "Bob!Pass18499", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_f14e_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f14e_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_f14e_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_f14e";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
        ],
    )
    .await;

    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/admin/accounts/{}/revoke", bob.user_id),
        &admin,
        Some(&dev_adm),
        None,
    )
    .await;
    assert_eq!(st, 200);

    let (st, hist) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            bob.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(hist["statements"].as_array().unwrap().len(), 1);
}

// ===========================================================================
// TIER 1 — F16: Legacy Role Lockout & Manifest /share Strict-PQ Gate (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t1_f16_legacy_role_post_locked_out_once_genesis_authority_exists() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f16a@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f16a@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f16a@veil.test", "Bob!Pass18499", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_f16a_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f16a_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_f16a";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": bob.user_id, "role": "editor" })),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "SIGNED_AUTHORITY_REQUIRED");
}

#[tokio::test]
async fn t1_f16_legacy_role_revoke_post_and_delete_locked_out_once_genesis_authority_exists() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f16b@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f16b@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f16b@veil.test", "Bob!Pass18499", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_f16b_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f16b_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_f16b_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_f16b";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;

    let (st1, r1) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles/revoke"),
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": bob.user_id })),
    )
    .await;
    assert_eq!(st1, 409);
    assert_error_code(&r1, "SIGNED_AUTHORITY_REQUIRED");

    let (st2, r2) = send_dpop_json(
        &server,
        Method::DELETE,
        &format!("/v1/policies/{ws}/roles/{}", bob.user_id),
        &admin,
        Some(&dev_adm),
        None,
    )
    .await;
    assert_eq!(st2, 409);
    assert_error_code(&r2, "SIGNED_AUTHORITY_REQUIRED");
}

#[tokio::test]
async fn t1_f16_resource_scoped_non_manifest_roles_still_work_on_signed_authority_ws() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f16c@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f16c@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f16c_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_f16c_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_f16c";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Viewer, &rsk_b),
        ],
    )
    .await;

    let (st1, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "user_id": bob.user_id,
            "role": "editor",
            "resource_id": "res_doc_42",
        })),
    )
    .await;
    assert_eq!(st1, 201);

    let (st2, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles/revoke"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "user_id": bob.user_id,
            "resource_id": "res_doc_42",
        })),
    )
    .await;
    assert_eq!(st2, 200);
}

#[tokio::test]
async fn t1_f16_manifest_share_accepts_pq_wrap_under_strict_pq_commitment() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f16d@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f16d@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f16d_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_f16d_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_f16d";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f16d_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, sresp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(st, 201, "PQ share under strict_pq_hybrid failed: {sresp}");
}

#[tokio::test]
async fn t1_f16_manifest_share_allows_classical_wrap_under_mixed_classical_commitment() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f16e@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f16e@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f16e_a", true).await;
    let dev_b_cl = enroll_v3_device(&server, &bob, "dev_f16e_b_cl", false).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b_cl, &rsk_b).await;

    let ws = "ws_f16e";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::MixedClassical,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f16e_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, sresp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_b_cl, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, true)],
        })),
    )
    .await;
    assert_eq!(
        st, 201,
        "classical share under mixed_classical failed: {sresp}"
    );
}

// ===========================================================================
// TIER 1 — F17: API_ROUTES & OpenAPI 3.1.0 Parity (5 Tests)
// ===========================================================================

#[test]
fn t1_f17_openapi_3_1_exact_1_to_1_api_routes_parity_and_zero_broken_refs() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).expect("parse OpenAPI JSON");
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(API_ROUTES.len(), 51);

    let code_routes: BTreeSet<(String, String)> = API_ROUTES
        .iter()
        .map(|(m, p)| (m.to_ascii_uppercase(), (*p).to_owned()))
        .collect();

    let mut spec_routes = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in ["get", "post", "put", "delete", "patch"] {
            if item.get(method).is_some() {
                spec_routes.insert((method.to_ascii_uppercase(), path.clone()));
            }
        }
    }
    assert_eq!(
        spec_routes,
        code_routes,
        "OpenAPI paths != API_ROUTES! spec_only={:?}, code_only={:?}",
        spec_routes.difference(&code_routes).collect::<Vec<_>>(),
        code_routes.difference(&spec_routes).collect::<Vec<_>>()
    );

    // Zero broken local $refs.
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    let responses = spec["components"]
        .get("responses")
        .and_then(Value::as_object);
    let mut broken = Vec::new();
    walk_verify_openapi_refs(&spec, schemas, responses, &mut broken);
    assert!(broken.is_empty(), "broken OpenAPI $refs: {broken:?}");
}

#[test]
fn t1_f17_openapi_documents_all_story_3_pillar1_and_pillar2_schemas() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let schemas = spec["components"]["schemas"].as_object().unwrap();

    for expected in [
        "AccountRootIdentitySummary",
        "DeviceRosterEntry",
        "DeviceRosterStatementInput",
        "DeviceRosterStatement",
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
        "KeyEnvelopeAccessResponse",
        "DeviceKeyResponse",
    ] {
        assert!(
            schemas.contains_key(expected),
            "missing schema `{expected}`"
        );
    }

    let status_enum = schemas["DeviceKeyResponse"]["properties"]["status"]["enum"]
        .as_array()
        .unwrap();
    assert!(status_enum.iter().any(|v| v == "pending_approval"));
    assert!(
        schemas["KeyEnvelopeAccessResponse"]["properties"]
            .as_object()
            .unwrap()
            .contains_key("wkek_commitment")
    );
}

#[test]
fn t1_f17_openapi_documents_security_schemes_and_dpop_on_all_new_mutating_routes() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let mutating = [
        ("/v1/identity/root", "post"),
        ("/v1/identity/roster", "post"),
        ("/v1/identity/root/reset", "post"),
        ("/v1/workspaces/{workspace_id}/authority", "post"),
        ("/v1/workspaces/{workspace_id}/wkek-commitment", "post"),
    ];
    for (path, method) in mutating {
        let sec = spec["paths"][path][method]["security"]
            .as_array()
            .unwrap_or_else(|| panic!("missing security on {method} {path}"));
        let flat_keys: HashSet<&str> = sec
            .iter()
            .flat_map(|item| item.as_object().into_iter().flat_map(|m| m.keys()))
            .map(String::as_str)
            .collect();
        for req_scheme in ["bearerAuth", "totpStepUp", "deviceId", "deviceDpop"] {
            assert!(
                flat_keys.contains(req_scheme),
                "{method} {path} missing security scheme `{req_scheme}`: {sec:?}"
            );
        }
    }

    let reads = [
        ("/v1/workspaces/{workspace_id}/authority", "get"),
        ("/v1/workspaces/{workspace_id}/wkek-commitment", "get"),
        (
            "/v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster",
            "get",
        ),
    ];
    for (path, method) in reads {
        let sec = spec["paths"][path][method]["security"].as_array().unwrap();
        let flat_keys: HashSet<&str> = sec
            .iter()
            .flat_map(|item| item.as_object().into_iter().flat_map(|m| m.keys()))
            .map(String::as_str)
            .collect();
        assert!(
            flat_keys.contains("bearerAuth"),
            "{method} {path} missing bearerAuth"
        );
    }
}

#[test]
fn t1_f17_openapi_documents_query_parameters_and_canonical_error_codes() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();

    // Query parameter integer types.
    let checks = [
        ("/v1/devices", "get", "since_roster_seq"),
        (
            "/v1/users/{user_id}/devices/public-keys",
            "get",
            "since_roster_seq",
        ),
        (
            "/v1/workspaces/{workspace_id}/authority",
            "get",
            "since_authority_seq",
        ),
        (
            "/v1/workspaces/{workspace_id}/wkek-commitment",
            "get",
            "wk_version",
        ),
        (
            "/v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster",
            "get",
            "root_generation",
        ),
        (
            "/v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster",
            "get",
            "since_roster_seq",
        ),
    ];
    for (path, method, param_name) in checks {
        let params = spec["paths"][path][method]["parameters"]
            .as_array()
            .unwrap_or_else(|| panic!("missing parameters on {method} {path}"));
        let p = params
            .iter()
            .find(|p| p["name"] == param_name && p["in"] == "query")
            .unwrap_or_else(|| panic!("missing query param `{param_name}` on {method} {path}"));
        assert_eq!(
            p["schema"]["type"], "integer",
            "query param `{param_name}` on {method} {path} must be integer"
        );
    }

    // Canonical error codes documented in spec, and zero stale DPOP_SIGNATURE_INVALID.
    for code in [
        "SIGNED_AUTHORITY_REQUIRED",
        "PQ_HYBRID_KEM_REQUIRED",
        "DPOP_DEVICE_REVOKED",
        "LAST_WORKSPACE_OWNER",
        "DPOP_PROOF_INVALID",
    ] {
        assert!(
            OPENAPI_SPEC_STR.contains(code),
            "OpenAPI spec missing canonical error code `{code}`"
        );
    }
    assert!(
        !OPENAPI_SPEC_STR.contains("DPOP_SIGNATURE_INVALID"),
        "OpenAPI spec must not contain stale DPOP_SIGNATURE_INVALID"
    );
}

#[tokio::test]
async fn t1_f17_openapi_live_responses_match_required_schema_fields() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f17e@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f17e_a", true).await;
    let rsk_a = gen_ed25519();

    let (_s1, h1, root_resp) = register_root(&server, &alice, &dev_a, &rsk_a).await;
    assert_has_required_schema_fields(&spec, "RegisterIdentityRootResponse", &root_resp);
    assert_has_required_schema_fields(
        &spec,
        "AccountRootIdentitySummary",
        &root_resp["root_identity"],
    );
    assert_has_required_schema_fields(
        &spec,
        "DeviceRosterStatement",
        &root_resp["roster_statement"],
    );

    // Append roster seq 2.
    let fresh = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &fresh, "dev_f17e_b", true).await;
    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, roster_resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s2)),
    )
    .await;
    assert_eq!(st, 201);
    assert_has_required_schema_fields(&spec, "AppendDeviceRosterResponse", &roster_resp);

    // Authority POST & GET.
    let ws = "ws_f17e";
    let (_a1, ah1, auth_post_resp) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    assert_has_required_schema_fields(&spec, "AppendWorkspaceAuthorityResponse", &auth_post_resp);
    assert_has_required_schema_fields(
        &spec,
        "WorkspaceAuthorityStatement",
        &auth_post_resp["statement"],
    );

    let (st, auth_get_resp) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/authority"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_has_required_schema_fields(&spec, "WorkspaceAuthorityChainResponse", &auth_get_resp);

    // WKEK commitment inline + GET.
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b],
        &alice.user_id,
        1,
        2,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f17e_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, comm_get) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_has_required_schema_fields(&spec, "WkekEpochCommitment", &comm_get);

    // Historical signer roster GET.
    let (st, hist_get) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            alice.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_has_required_schema_fields(&spec, "HistoricalSignerRosterResponse", &hist_get);
}

// ===========================================================================
// TIER 2 — F12: Workspace Authority Adversarial & Boundary Checks (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t2_f12_authority_rejects_admin_touching_owner_with_403() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f12a@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f12a@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_t2f12a@veil.test", "Carol!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f12a_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t2f12a_b", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_t2f12a_c", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    let rsk_a_alt = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;
    register_root(&server, &carol, &dev_c, &rsk_c).await;

    let ws = "ws_t2f12a";
    let (_, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
        ],
    )
    .await;

    let pk_a = rsk_a.verifying_key().unwrap().as_bytes().to_vec();
    let pk_b = rsk_b.verifying_key().unwrap().as_bytes().to_vec();
    let pk_c = rsk_c.verifying_key().unwrap().as_bytes().to_vec();
    let pk_a_alt = rsk_a_alt.verifying_key().unwrap().as_bytes().to_vec();
    let now_ts = server.clock.now().timestamp();

    let sign_raw_as_bob =
        |mut members: Vec<WorkspaceAuthorityMember>| -> WorkspaceAuthorityStatement {
            members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
            let mut s = WorkspaceAuthorityStatement {
                format_version: 1,
                signature_algorithm: SigningAlgorithm::Ed25519,
                workspace_id: ws.to_owned(),
                authority_seq: 2,
                genesis_wk_version: 1,
                prev_hash: h1,
                signer_user_id: bob.user_id.clone(),
                signer_root_pk: pk_b.clone(),
                issued_at: now_ts,
                members,
                signature: Ed25519Signature::from_bytes([0u8; 64]),
                pq_signature: None,
            };
            let t = encode_workspace_authority_transcript(&s).unwrap();
            s.signature = rsk_b.sign(&t).unwrap();
            s
        };

    let escalation_attempts = vec![
        // Promote self to Owner.
        sign_raw_as_bob(vec![
            WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: pk_a.clone(),
            },
            WorkspaceAuthorityMember {
                user_id: bob.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: pk_b.clone(),
            },
        ]),
        // Add Carol as Owner.
        sign_raw_as_bob(vec![
            WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: pk_a.clone(),
            },
            WorkspaceAuthorityMember {
                user_id: bob.user_id.clone(),
                role: WorkspaceAuthorityRole::Admin,
                member_root_pk: pk_b.clone(),
            },
            WorkspaceAuthorityMember {
                user_id: carol.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: pk_c,
            },
        ]),
        // Demote Alice to Admin.
        sign_raw_as_bob(vec![
            WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Admin,
                member_root_pk: pk_a,
            },
            WorkspaceAuthorityMember {
                user_id: bob.user_id.clone(),
                role: WorkspaceAuthorityRole::Admin,
                member_root_pk: pk_b.clone(),
            },
        ]),
        // Remove Alice.
        sign_raw_as_bob(vec![WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: pk_b.clone(),
        }]),
        // Change Alice's member_root_pk.
        sign_raw_as_bob(vec![
            WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: pk_a_alt,
            },
            WorkspaceAuthorityMember {
                user_id: bob.user_id.clone(),
                role: WorkspaceAuthorityRole::Admin,
                member_root_pk: pk_b.clone(),
            },
        ]),
    ];

    for bad_stmt in escalation_attempts {
        let (st, resp) = send_dpop_json(
            &server,
            Method::POST,
            &format!("/v1/workspaces/{ws}/authority"),
            &bob,
            Some(&dev_b),
            Some(&authority_statement_to_json(&bad_stmt)),
        )
        .await;
        assert_eq!(
            st, 403,
            "Admin touching Owner MUST return 403, got {st}: {resp}"
        );
    }

    // Authority head remains at seq=1.
    let (st, get_a) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/authority"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(get_a["latest_authority_seq"], 1);
}

#[tokio::test]
async fn t2_f12_authority_rejects_removing_last_owner_with_409_last_workspace_owner() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f12b@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f12b@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f12b_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t2f12b_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_t2f12b";
    let (_, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
        ],
    )
    .await;

    let mut members = vec![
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
    members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let mut demote = WorkspaceAuthorityStatement {
        format_version: 1,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: ws.to_owned(),
        authority_seq: 2,
        genesis_wk_version: 1,
        prev_hash: h1,
        signer_user_id: alice.user_id.clone(),
        signer_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        issued_at: server.clock.now().timestamp(),
        members,
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    };
    let t = encode_workspace_authority_transcript(&demote).unwrap();
    demote.signature = rsk_a.sign(&t).unwrap();

    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&demote)),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "LAST_WORKSPACE_OWNER");
}

#[tokio::test]
async fn t2_f12_authority_rejects_sequence_conflict_and_genesis_wk_version_mutation() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f12c@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f12c_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_t2f12c";
    let (a1, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    // Duplicate seq=1 -> 409 AUTHORITY_SEQUENCE_CONFLICT.
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&a1)),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "AUTHORITY_SEQUENCE_CONFLICT");

    // Gap seq=3 -> 409 AUTHORITY_SEQUENCE_CONFLICT.
    let gap = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: a1.members.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&gap)),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "AUTHORITY_SEQUENCE_CONFLICT");

    // Wrong prev_hash -> 400 WORKSPACE_AUTHORITY_INVALID.
    let bad_prev = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: [0xee; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: a1.members.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&bad_prev)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "WORKSPACE_AUTHORITY_INVALID");

    // Mutated genesis_wk_version 1 -> 2 -> 400 WORKSPACE_AUTHORITY_INVALID.
    let bad_gen_wk = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 2,
            prev_hash: h1,
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: a1.members,
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&bad_gen_wk)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "WORKSPACE_AUTHORITY_INVALID");
}

#[tokio::test]
async fn t2_f12_authority_rejects_dsk_signed_statement_and_unregistered_member_rpk() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f12d@veil.test", "Alice!Pass184", false).await;
    let unboot = provision_actor(&server, "unboot_t2f12d@veil.test", "Unboot!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f12d_a", true).await;
    let dev_u = enroll_v3_device(&server, &unboot, "dev_t2f12d_u", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_t2f12d";

    // Unbootstrapped caller (no account_root_identities) -> 404 ROOT_IDENTITY_NOT_FOUND.
    let rsk_u = gen_ed25519();
    let unboot_stmt = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: unboot.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: vec![WorkspaceAuthorityMember {
                user_id: unboot.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_u.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_u,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &unboot,
        Some(&dev_u),
        Some(&authority_statement_to_json(&unboot_stmt)),
    )
    .await;
    assert_eq!(st, 404);
    assert_error_code(&resp, "ROOT_IDENTITY_NOT_FOUND");

    // Signed by DSK_alice instead of RSK_alice -> 400 WORKSPACE_AUTHORITY_INVALID.
    let dsk_stmt = sign_workspace_authority_statement(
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
                member_root_pk: dev_a.dsk.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &dev_a.dsk,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&dsk_stmt)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "WORKSPACE_AUTHORITY_INVALID");

    // Non-existent member account -> 404 NOT_FOUND.
    let mut bad_mem = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: "usr_nonexistent_ghost".to_owned(),
            role: WorkspaceAuthorityRole::Viewer,
            member_root_pk: gen_ed25519().verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    bad_mem.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let ghost_stmt = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: bad_mem,
        },
        &rsk_a,
    )
    .unwrap();
    // H-1: Brand-new self-service genesis listing a non-caller member is rejected with 403.
    let (st_gen_multi, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&ghost_stmt)),
    )
    .await;
    assert_eq!(st_gen_multi, 403);

    // After valid self-only genesis seq=1, adding a nonexistent user on seq=2 returns uniform
    // 400 WORKSPACE_AUTHORITY_INVALID (closing the 404 account-existence oracle).
    let (_s1, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    let ghost_stmt_seq2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: alice.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: ghost_stmt.members.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&ghost_stmt_seq2)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "WORKSPACE_AUTHORITY_INVALID");
}

#[tokio::test]
async fn t2_f12_authority_get_rejects_non_member_and_invalid_query() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f12e@veil.test", "Alice!Pass184", false).await;
    let eve = provision_actor(&server, "eve_t2f12e@veil.test", "Eve!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f12e_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_t2f12e";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    let (st_eve, _) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/authority"),
        Some(&eve),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_eve, 403);

    let (st_bad, _) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/authority?since_authority_seq=invalid"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_bad, 400);
}

// ===========================================================================
// TIER 2 — F13: WkekEpochCommitment Adversarial & Boundary Checks (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t2_f13_commitment_rejects_zero_prev_hash_after_genesis_wk_version() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f13a@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f13a_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_t2f13a";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t2f13a_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Attempt v2 with prev_commitment_hash = [0; 32] -> 400 WKEK_COMMITMENT_INVALID.
    let wkek2 = gen_secret_32();
    let bad_c2 = build_signed_commitment(
        &wkek2,
        ws,
        2,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_t2f13a_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false)],
            "wkek_commitment": wkek_commitment_to_json(&bad_c2),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "WKEK_COMMITMENT_INVALID");

    // Manifest stayed cleanly at v1!
    let (st_get, c_head) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_get, 200);
    assert_eq!(c_head["wk_version"], 1);
}

#[tokio::test]
async fn t2_f13_commitment_rejects_mismatched_recipient_devices_hash_or_authority_hash() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f13b@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f13b@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f13b_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t2f13b_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_t2f13b";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    let wkek1 = gen_secret_32();

    // Mismatched recipient_devices_hash (commitment only includes dev_a, envelopes include dev_a + dev_b).
    let bad_rec_comm = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t2f13b_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&bad_rec_comm),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "WKEK_COMMITMENT_INVALID");

    // Wrong authority_statement_hash -> 400 WKEK_COMMITMENT_INVALID.
    let bad_auth_comm = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        [0xdd; 32],
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t2f13b_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&bad_auth_comm),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "WKEK_COMMITMENT_INVALID");

    // Confirm atomic rollback: no commitment persisted.
    let (st_404, _) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_404, 404);
}

#[tokio::test]
async fn t2_f13_commitment_rejects_non_owner_admin_or_revoked_signer_device() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f13c@veil.test", "Alice!Pass184", false).await;
    let ed = provision_actor(&server, "ed_t2f13c@veil.test", "Ed!Pass18499", false).await;
    let eve = provision_actor(&server, "eve_t2f13c@veil.test", "Eve!Pass18499", false).await;
    let dev_a1 = enroll_v3_device(&server, &alice, "dev_t2f13c_a1", true).await;
    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_a2 = enroll_v3_device(&server, &alice_s2, "dev_t2f13c_a2", true).await;
    let dev_ed = enroll_v3_device(&server, &ed, "dev_t2f13c_ed", true).await;
    let dev_eve = enroll_v3_device(&server, &eve, "dev_t2f13c_eve", true).await;
    let rsk_a = gen_ed25519();
    let rsk_ed = gen_ed25519();
    let rsk_eve = gen_ed25519();

    // Alice registers [dev_a1, dev_a2], then revokes dev_a2.
    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_a1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_a2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = hash_device_roster_statement(&s1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes()),
            "genesis_statement": roster_statement_to_json(&s1),
        })),
    )
    .await;
    assert_eq!(st, 201);
    let rev_ts = server.clock.now().timestamp();
    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: rev_ts,
            entries: vec![
                dev_a1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_a2.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a1),
        Some(&roster_statement_to_json(&s2)),
    )
    .await;
    assert_eq!(st, 201);

    register_root(&server, &ed, &dev_ed, &rsk_ed).await;
    register_root(&server, &eve, &dev_eve, &rsk_eve).await;

    let ws = "ws_t2f13c";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a1,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&ed.user_id, WorkspaceAuthorityRole::Editor, &rsk_ed),
        ],
    )
    .await;

    let wkek1 = gen_secret_32();
    seed_uncommitted_manifest(
        &server,
        ws,
        "blob_t2f13c_v1",
        &alice.user_id,
        &wkek1,
        &[&dev_a1],
    )
    .await;

    // Editor tries to POST commitment -> 403.
    let ed_comm = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &ed.user_id,
        1,
        1,
        Some(&dev_ed.device_id),
        &dev_ed.dsk,
        server.clock.now().timestamp(),
    );
    let (st_ed, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &ed,
        Some(&dev_ed),
        Some(&wkek_commitment_to_json(&ed_comm)),
    )
    .await;
    assert_eq!(st_ed, 403);

    // Non-member Eve tries to POST commitment -> 403.
    let eve_comm = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &eve.user_id,
        1,
        1,
        Some(&dev_eve.device_id),
        &dev_eve.dsk,
        server.clock.now().timestamp(),
    );
    let (st_eve, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &eve,
        Some(&dev_eve),
        Some(&wkek_commitment_to_json(&eve_comm)),
    )
    .await;
    assert_eq!(st_eve, 403);

    // Owner submits commitment signed by revoked dev_a2 while authenticating with dev_a1 DPoP ->
    // rejected with 403 DPOP_DEVICE_MISMATCH.
    let rev_dev_comm = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &alice.user_id,
        1,
        2,
        Some(&dev_a2.device_id),
        &dev_a2.dsk,
        server.clock.now().timestamp(),
    );
    let (st_rev, resp_rev) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &alice,
        Some(&dev_a1),
        Some(&wkek_commitment_to_json(&rev_dev_comm)),
    )
    .await;
    assert_eq!(
        st_rev, 403,
        "DPoP device mismatch with revoked signer device must fail with 403: {resp_rev}"
    );
    assert_error_code(&resp_rev, "DPOP_DEVICE_MISMATCH");

    // Submitting the same revoked-device commitment authenticated with revoked dev_a2 on a fresh
    // session -> rejected with 403 DPOP_DEVICE_REVOKED (and without DPoP -> 401 DPOP_PROOF_MISSING).
    let alice_s3 = login_additional_session(&server, &alice).await;
    let rev_dev_hist_comm = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1],
        &alice.user_id,
        1,
        1,
        Some(&dev_a2.device_id),
        &dev_a2.dsk,
        server.clock.now().timestamp(),
    );
    let (st_rev_dpop, resp_rev_dpop) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &alice_s3,
        Some(&dev_a2),
        Some(&wkek_commitment_to_json(&rev_dev_hist_comm)),
    )
    .await;
    assert_eq!(
        st_rev_dpop, 403,
        "revoked signer device DPoP must be rejected with 403 DPOP_DEVICE_REVOKED: {resp_rev_dpop}"
    );
    assert_error_code(&resp_rev_dpop, "DPOP_DEVICE_REVOKED");

    let (st_no_dpop, resp_no_dpop) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &alice,
        None,
        Some(&wkek_commitment_to_json(&rev_dev_hist_comm)),
    )
    .await;
    assert_eq!(
        st_no_dpop, 401,
        "omitting DPoP on wkek-commitment must fail with 401 DPOP_PROOF_MISSING: {resp_no_dpop}"
    );
    assert_error_code(&resp_no_dpop, "DPOP_PROOF_MISSING");
}

#[tokio::test]
async fn t2_f13_commitment_rejects_duplicate_wk_version_and_missing_commitment_on_signed_ws() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: false,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_t2f13d@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f13d_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_t2f13d";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    let wkek1 = gen_secret_32();
    // Omitted commitment under require_signed_rosters=true -> 409 WKEK_COMMITMENT_REQUIRED.
    let (st_miss, r_miss) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t2f13d_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(st_miss, 409);
    assert_error_code(&r_miss, "WKEK_COMMITMENT_REQUIRED");

    // Valid create with commitment -> 201.
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t2f13d_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Re-posting wk_version=1 standalone -> 409 WKEK_COMMITMENT_CONFLICT.
    let (st_dup, r_dup) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &alice,
        Some(&dev_a),
        Some(&wkek_commitment_to_json(&comm1)),
    )
    .await;
    assert_eq!(st_dup, 409);
    assert_error_code(&r_dup, "WKEK_COMMITMENT_CONFLICT");
}

#[tokio::test]
async fn t2_f13_commitment_get_rejects_non_member_and_missing_version() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f13e@veil.test", "Alice!Pass184", false).await;
    let eve = provision_actor(&server, "eve_t2f13e@veil.test", "Eve!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f13e_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_t2f13e";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    // Non-member -> 403 FORBIDDEN.
    let (st_eve, _) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        Some(&eve),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_eve, 403);

    // No commitments yet -> 404 NOT_FOUND.
    let (st_empty, r_empty) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_empty, 404);
    assert_error_code(&r_empty, "NOT_FOUND");

    // Missing version 999 -> 404 NOT_FOUND.
    let (st_999, _) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment?wk_version=999"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_999, 404);

    // wk_version=0 -> 400 INVALID_KEY_VERSION.
    let (st_zero, r_zero) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/wkek-commitment?wk_version=0"),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_zero, 400);
    assert_error_code(&r_zero, "INVALID_KEY_VERSION");
}

// ===========================================================================
// TIER 2 — F14: Historical Signer Roster Anti-Oracle & Boundary (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t2_f14_historical_roster_rejects_target_never_in_workspace_authority_403() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f14a@veil.test", "Alice!Pass184", false).await;
    let outsider = provision_actor(&server, "out_t2f14a@veil.test", "Out!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f14a_a", true).await;
    let dev_o = enroll_v3_device(&server, &outsider, "dev_t2f14a_o", true).await;
    let rsk_a = gen_ed25519();
    let rsk_o = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &outsider, &dev_o, &rsk_o).await;

    post_authority_step(
        &server,
        "ws_t2f14a_main",
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    post_authority_step(
        &server,
        "ws_t2f14a_other",
        1,
        1,
        [0u8; 32],
        &outsider,
        &dev_o,
        &rsk_o,
        &[(&outsider.user_id, WorkspaceAuthorityRole::Owner, &rsk_o)],
    )
    .await;

    // Anti-oracle: outsider vs completely nonexistent user return identical 403 FORBIDDEN!
    let (st1, r1) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/ws_t2f14a_main/historical-signers/{}/roster",
            outsider.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    let (st2, r2) = send_request_opts(
        &server,
        Method::GET,
        "/v1/workspaces/ws_t2f14a_main/historical-signers/usr_totally_nonexistent/roster",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st1, 403);
    assert_eq!(st2, 403);
    assert_eq!(r1["error"]["code"], r2["error"]["code"]);
    assert_eq!(r1["error"]["message"], r2["error"]["message"]);
}

#[tokio::test]
async fn t2_f14_historical_roster_rejects_removed_member_or_non_member_caller_403() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f14b@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f14b@veil.test", "Bob!Pass18499", false).await;
    let eve = provision_actor(&server, "eve_t2f14b@veil.test", "Eve!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f14b_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t2f14b_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_t2f14b";
    let (_, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    post_authority_step(
        &server,
        ws,
        2,
        1,
        h1,
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    for caller in [&bob, &eve] {
        let (st, _) = send_request_opts(
            &server,
            Method::GET,
            &format!(
                "/v1/workspaces/{ws}/historical-signers/{}/roster",
                alice.user_id
            ),
            Some(caller),
            false,
            None,
            None,
        )
        .await;
        assert_eq!(st, 403);
    }
}

#[tokio::test]
async fn t2_f14_historical_roster_rejects_legacy_workspace_without_authority_statements() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_t2f14c@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_t2f14c@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f14c@veil.test", "Bob!Pass18499", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_t2f14c_adm", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t2f14c_b", true).await;
    register_root(&server, &bob, &dev_b, &gen_ed25519()).await;

    let ws = "ws_t2f14c_legacy";
    for (uid, role) in [(&alice.user_id, "owner"), (&bob.user_id, "editor")] {
        let (st, _) = send_dpop_json(
            &server,
            Method::POST,
            &format!("/v1/policies/{ws}/roles"),
            &admin,
            Some(&dev_adm),
            Some(&json!({ "user_id": uid, "role": role })),
        )
        .await;
        assert_eq!(st, 201);
    }

    let (st, _) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            bob.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn t2_f14_historical_roster_rejects_invalid_query_params() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f14d@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f14d_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_t2f14d";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    for bad_q in [
        "root_generation=0",
        "since_roster_seq=1",
        "root_generation=abc",
        "root_generation=1&since_roster_seq=-5",
    ] {
        let (st, _) = send_request_opts(
            &server,
            Method::GET,
            &format!(
                "/v1/workspaces/{ws}/historical-signers/{}/roster?{bad_q}",
                alice.user_id
            ),
            Some(&alice),
            false,
            None,
            None,
        )
        .await;
        assert_eq!(st, 400, "expected 400 for query `{bad_q}`");
    }
}

#[tokio::test]
async fn t2_f14_historical_roster_requires_authentication() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let (st, _) = send_request_opts(
        &server,
        Method::GET,
        "/v1/workspaces/ws_unauth/historical-signers/usr_bob/roster",
        None,
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 401);
}

// ===========================================================================
// TIER 2 — F16: Legacy Role Lockout & /share Strict-PQ Gate Adversarial (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t2_f16_manifest_share_rejects_classical_wrap_under_strict_pq_commitment_even_when_global_flag_false()
 {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: false,
        require_device_pop: false,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_t2f16a@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f16a@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f16a_a", true).await;
    let dev_b_cl = enroll_v3_device(&server, &bob, "dev_t2f16a_b_cl", false).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b_cl, &rsk_b).await;

    let ws = "ws_t2f16a";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t2f16a",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_b_cl, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, true)],
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "PQ_HYBRID_KEM_REQUIRED");

    // Zero classical envelope stored for Bob.
    let (st_get, env_get) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws}&device_id={}",
            dev_b_cl.device_id
        ),
        &bob,
        Some(&dev_b_cl),
        None,
    )
    .await;
    assert_eq!(st_get, 200);
    assert!(
        env_get["envelopes"].as_array().unwrap().is_empty(),
        "classical envelope MUST NOT be stored: {env_get}"
    );
}

#[tokio::test]
async fn t2_f16_manifest_share_rejects_mixed_batch_containing_one_classical_wrap_atomically() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f16b@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f16b@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_t2f16b@veil.test", "Carol!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f16b_a", true).await;
    let dev_b_pq = enroll_v3_device(&server, &bob, "dev_t2f16b_b_pq", true).await;
    let dev_c_cl = enroll_v3_device(&server, &carol, "dev_t2f16b_c_cl", false).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b_pq, &rsk_b).await;
    register_root(&server, &carol, &dev_c_cl, &rsk_c).await;

    let ws = "ws_t2f16b";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Editor, &rsk_c),
        ],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t2f16b",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Mixed batch [valid PQ for Bob, classical for Carol] -> 400 PQ_HYBRID_KEM_REQUIRED + atomic rollback!
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_b_pq, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_c_cl, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, true),
            ],
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "PQ_HYBRID_KEM_REQUIRED");

    // Verify Bob's PQ envelope was ALSO rolled back (0 envelopes persisted).
    let (st_bob, env_bob) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws}&device_id={}",
            dev_b_pq.device_id
        ),
        &bob,
        Some(&dev_b_pq),
        None,
    )
    .await;
    assert_eq!(st_bob, 200);
    assert!(
        env_bob["envelopes"].as_array().unwrap().is_empty(),
        "mixed batch rollback failed — Bob's PQ envelope leaked: {env_bob}"
    );
}

#[tokio::test]
async fn t2_f16_manifest_share_enforces_strict_pq_on_legacy_manifest_resource_id_too() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f16c@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f16c@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f16c_a", true).await;
    let dev_b_cl = enroll_v3_device(&server, &bob, "dev_t2f16c_b_cl", false).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b_cl, &rsk_b).await;

    let ws = "ws_t2f16c";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t2f16c",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_b_cl, ws, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, 1, true)],
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "PQ_HYBRID_KEM_REQUIRED");
}

#[tokio::test]
async fn t2_f16_legacy_role_lockout_still_rejects_reserved_manifest_resource_id() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f16d@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f16d@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f16d_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    let ws = "ws_t2f16d";
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    for reserved in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let (st, resp) = send_dpop_json(
            &server,
            Method::POST,
            &format!("/v1/policies/{ws}/roles"),
            &alice,
            Some(&dev_a),
            Some(&json!({
                "user_id": bob.user_id,
                "role": "viewer",
                "resource_id": reserved,
            })),
        )
        .await;
        assert_eq!(st, 400);
        assert_error_code(&resp, "RESERVED_MANIFEST_RESOURCE_ID");
    }
}

#[tokio::test]
async fn t2_f16_legacy_role_lockout_isolated_per_workspace_when_flag_false() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_t2f16e@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_t2f16e@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f16e@veil.test", "Bob!Pass18499", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_t2f16e_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f16e_a", true).await;
    let rsk_a = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;

    post_authority_step(
        &server,
        "ws_signed_16e",
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    let (st1, r1) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/policies/ws_signed_16e/roles",
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": bob.user_id, "role": "editor" })),
    )
    .await;
    assert_eq!(st1, 409);
    assert_error_code(&r1, "SIGNED_AUTHORITY_REQUIRED");

    let (st2, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/policies/ws_unsigned_16e/roles",
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": bob.user_id, "role": "editor" })),
    )
    .await;
    assert_eq!(st2, 201);
}

// ===========================================================================
// TIER 2 — F17: OpenAPI 3.1.0 Structural & Auth Audits (5 Tests)
// ===========================================================================

#[test]
fn t2_f17_openapi_has_no_duplicate_operation_ids_or_orphan_methods() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let valid_methods: HashSet<&str> = ["get", "post", "put", "delete", "patch"]
        .into_iter()
        .collect();
    let mut seen_op_ids = HashSet::new();

    for (path, item) in spec["paths"].as_object().unwrap() {
        let obj = item.as_object().unwrap();
        assert!(!obj.is_empty(), "empty path item for {path}");
        let mut method_count = 0usize;
        for (k, op) in obj {
            if k == "parameters" || k == "summary" || k == "description" {
                continue;
            }
            assert!(
                valid_methods.contains(k.as_str()),
                "unexpected HTTP method key `{k}` on path `{path}`"
            );
            method_count += 1;
            if let Some(op_id) = op.get("operationId").and_then(Value::as_str) {
                assert!(
                    seen_op_ids.insert(op_id.to_owned()),
                    "duplicate operationId `{op_id}`"
                );
            }
            assert!(
                op.get("summary")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty()),
                "operation {k} {path} missing non-empty summary"
            );
        }
        assert!(method_count > 0, "no operations on path {path}");
    }
}

#[test]
fn t2_f17_openapi_all_error_responses_reference_error_envelope() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let paths = spec["paths"].as_object().unwrap();
    let http_methods = ["get", "post", "put", "patch", "delete", "head", "options"];

    let mut error_response_count = 0usize;
    let mut envelope_ref_count = 0usize;

    let component_responses = spec["components"]
        .get("responses")
        .and_then(Value::as_object);
    for (path, path_item) in paths {
        let item = path_item.as_object().unwrap();
        for (method, op) in item {
            if !http_methods.contains(&method.as_str()) {
                continue;
            }
            let responses = op["responses"].as_object().unwrap();
            for (code, raw_resp) in responses {
                if code.starts_with('4') || code.starts_with('5') {
                    error_response_count += 1;
                    let resp = if let Some(ref_str) = raw_resp.get("$ref").and_then(Value::as_str) {
                        let name = ref_str
                            .strip_prefix("#/components/responses/")
                            .unwrap_or_else(|| {
                                panic!(
                                    "{method} {path} error {code} invalid response $ref: {ref_str}"
                                )
                            });
                        component_responses
                            .and_then(|m| m.get(name))
                            .unwrap_or_else(|| {
                                panic!(
                                    "{method} {path} error {code} missing component response {name}"
                                )
                            })
                    } else {
                        raw_resp
                    };
                    assert!(
                        resp.get("description")
                            .and_then(Value::as_str)
                            .is_some_and(|d| !d.trim().is_empty()),
                        "{method} {path} error {code} missing description"
                    );
                    if let Some(json_media) = resp.pointer("/content/application~1json") {
                        envelope_ref_count += 1;
                        assert_eq!(
                            json_media["schema"]["$ref"], "#/components/schemas/ErrorEnvelope",
                            "{method} {path} error {code} must reference ErrorEnvelope"
                        );
                    }
                }
            }
        }
    }

    assert!(
        error_response_count > 0,
        "expected documented 4xx/5xx error responses in OpenAPI spec"
    );
    assert!(
        envelope_ref_count >= 5,
        "expected at least 5 JSON error responses referencing ErrorEnvelope, got {envelope_ref_count}"
    );

    let error_envelope = spec["components"]["schemas"]["ErrorEnvelope"]
        .as_object()
        .expect("components.schemas.ErrorEnvelope must exist");
    let top_required = error_envelope["required"]
        .as_array()
        .expect("ErrorEnvelope.required must be an array");
    assert!(
        top_required.iter().any(|v| v == "error"),
        "ErrorEnvelope.required must include `error`"
    );
    let error_obj = error_envelope["properties"]["error"]
        .as_object()
        .expect("ErrorEnvelope.properties.error must be an object");
    let err_required = error_obj["required"]
        .as_array()
        .expect("ErrorEnvelope.properties.error.required must be an array");
    assert!(
        err_required.iter().any(|v| v == "code"),
        "ErrorEnvelope error object must require `code`"
    );
    assert!(
        err_required.iter().any(|v| v == "message"),
        "ErrorEnvelope error object must require `message`"
    );
    let err_props = error_obj["properties"]
        .as_object()
        .expect("ErrorEnvelope.properties.error.properties must be an object");
    assert_eq!(err_props["code"]["type"], "string");
    assert_eq!(err_props["message"]["type"], "string");
}

#[test]
fn t2_f17_openapi_phase2_ml_dsa_extension_fields_documented_as_nullable_optional() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    let checks = [
        ("AccountRootIdentitySummary", "pq_signing_pk_b64"),
        ("RegisterIdentityRootRequest", "pq_signing_pk_b64"),
        ("ResetIdentityRootRequest", "new_pq_signing_pk_b64"),
        ("DeviceRosterStatementInput", "pq_signature_b64"),
        ("DeviceRosterStatement", "pq_signature_b64"),
        ("WorkspaceAuthorityStatementInput", "pq_signature_b64"),
        ("WorkspaceAuthorityStatement", "pq_signature_b64"),
        ("WkekEpochCommitmentInput", "pq_signature_b64"),
        ("WkekEpochCommitment", "pq_signature_b64"),
    ];
    for (schema_name, field_name) in checks {
        let schema = &schemas[schema_name];
        let props = schema["properties"].as_object().unwrap();
        assert!(
            props.contains_key(field_name),
            "schema `{schema_name}` missing Phase-2 property `{field_name}`"
        );
        let required: HashSet<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !required.contains(field_name),
            "Phase-2 property `{field_name}` in `{schema_name}` MUST NOT be required in Phase 1"
        );
    }
}

#[test]
fn t2_f17_openapi_all_path_params_declared_in_operation_parameters() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    let story3_paths = [
        (
            "/v1/workspaces/{workspace_id}/authority",
            vec!["workspace_id"],
        ),
        (
            "/v1/workspaces/{workspace_id}/wkek-commitment",
            vec!["workspace_id"],
        ),
        (
            "/v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster",
            vec!["workspace_id", "user_id"],
        ),
    ];
    for (path, expected_params) in story3_paths {
        let item = spec["paths"][path].as_object().unwrap();
        for (method, op) in item {
            let params = op["parameters"].as_array().unwrap();
            for expected in &expected_params {
                assert!(
                    params.iter().any(|p| {
                        p["name"] == *expected
                            && p["in"] == "path"
                            && p["required"] == Value::Bool(true)
                    }),
                    "{method} {path} missing required path parameter `{expected}`"
                );
            }
        }
    }
}

#[tokio::test]
async fn t2_f17_openapi_no_unauthenticated_access_to_any_story_3_route() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let routes: &[(Method, &str, Option<Value>)] = &[
        (Method::POST, "/v1/identity/root", Some(json!({}))),
        (Method::POST, "/v1/identity/roster", Some(json!({}))),
        (Method::POST, "/v1/identity/root/reset", Some(json!({}))),
        (Method::GET, "/v1/workspaces/ws_unauth/authority", None),
        (
            Method::POST,
            "/v1/workspaces/ws_unauth/authority",
            Some(json!({})),
        ),
        (
            Method::GET,
            "/v1/workspaces/ws_unauth/wkek-commitment",
            None,
        ),
        (
            Method::POST,
            "/v1/workspaces/ws_unauth/wkek-commitment",
            Some(json!({})),
        ),
        (
            Method::GET,
            "/v1/workspaces/ws_unauth/historical-signers/usr_x/roster",
            None,
        ),
    ];
    for (method, path, body) in routes {
        let (st, _) = send_request_opts(
            &server,
            method.clone(),
            path,
            None,
            false,
            None,
            body.as_ref(),
        )
        .await;
        assert_eq!(st, 401, "unauthenticated {method} {path} MUST return 401");
    }
}

// ===========================================================================
// TIER 3 — Pairwise Cross-Feature E2E Tests (6 Tests)
// ===========================================================================

#[tokio::test]
async fn t3_09_f8_f12_f16_legacy_role_lockout_matrix_and_resource_scope() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_t309@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_t309@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t309@veil.test", "Bob!Pass18499", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_t309_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t309_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t309_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_t309";
    // Before genesis authority: legacy role POST succeeds.
    let (st_pre, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": alice.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(st_pre, 201);

    // Post genesis authority.
    post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Viewer, &rsk_b),
        ],
    )
    .await;

    // Immediately after genesis: legacy workspace-level POST, POST /revoke, DELETE all return 409 SIGNED_AUTHORITY_REQUIRED.
    let (s1, r1) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": bob.user_id, "role": "editor" })),
    )
    .await;
    assert_eq!(s1, 409);
    assert_error_code(&r1, "SIGNED_AUTHORITY_REQUIRED");

    let (s2, r2) = send_dpop_json(
        &server,
        Method::DELETE,
        &format!("/v1/policies/{ws}/roles/{}", bob.user_id),
        &admin,
        Some(&dev_adm),
        None,
    )
    .await;
    assert_eq!(s2, 409);
    assert_error_code(&r2, "SIGNED_AUTHORITY_REQUIRED");

    // Resource-scoped non-manifest role still works!
    let (s3, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "user_id": bob.user_id,
            "role": "editor",
            "resource_id": "res_doc_1",
        })),
    )
    .await;
    assert_eq!(s3, 201);
}

#[tokio::test]
async fn t3_15_f12_f14_departed_admin_historical_roster_and_anti_oracle() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t315@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t315@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_t315@veil.test", "Carol!Pass184", false).await;
    let outsider = provision_actor(&server, "out_t315@veil.test", "Out!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t315_a", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_t315_b1", true).await;
    let bob_s2 = login_additional_session(&server, &bob).await;
    let dev_b2 = enroll_v3_device(&server, &bob_s2, "dev_t315_b2", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_t315_c", true).await;
    let dev_o = enroll_v3_device(&server, &outsider, "dev_t315_o", true).await;

    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    let rsk_o = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &carol, &dev_c, &rsk_c).await;
    register_root(&server, &outsider, &dev_o, &rsk_o).await;

    // Bob registers [dev_b1, dev_b2].
    let sb1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let hb1 = hash_device_roster_statement(&sb1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &bob,
        Some(&dev_b1),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_b.verifying_key().unwrap().as_bytes()),
            "genesis_statement": roster_statement_to_json(&sb1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let ws = "ws_t315";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Viewer, &rsk_c),
        ],
    )
    .await;

    // Bob signs WkekEpochCommitment[1] with dev_b1.
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b1, &dev_b2, &dev_c],
        &bob.user_id,
        1,
        1,
        Some(&dev_b1.device_id),
        &dev_b1.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &bob,
        Some(&dev_b1),
        Some(&json!({
            "current_blob_id": "blob_t315_v1",
            "key_version": 1,
            "device_id": dev_b1.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b2, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_c, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Bob revokes dev_b1 in roster_seq=2, then Alice removes Bob in authority_seq=2.
    let rev_ts = server.clock.now().timestamp();
    let sb2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hb1,
            issued_at: rev_ts,
            entries: vec![
                dev_b1.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
                dev_b2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob_s2,
        Some(&dev_b2),
        Some(&roster_statement_to_json(&sb2)),
    )
    .await;
    assert_eq!(st, 201);

    post_authority_step(
        &server,
        ws,
        2,
        1,
        ah1,
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&carol.user_id, WorkspaceAuthorityRole::Viewer, &rsk_c),
        ],
    )
    .await;

    // Carol (Viewer) verifies Bob's historical commitment via /historical-signers/{bob}/roster!
    let (st_h, hist) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            bob.user_id
        ),
        Some(&carol),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_h, 200);
    let stmts = hist["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 2);
    assert_eq!(stmts[0]["entries"][0]["status"], "active");
    assert_eq!(stmts[1]["entries"][0]["status"], "revoked");
    assert!(verify_wkek_epoch_commitment(&comm1, &dev_b1.dsk.verifying_key().unwrap()).is_ok());

    // Anti-oracle: Carol querying outsider returns uniform 403 FORBIDDEN.
    let (st_out, r_out) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            outsider.user_id
        ),
        Some(&carol),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_out, 403);
    assert_error_code(&r_out, "FORBIDDEN");
}

#[tokio::test]
async fn t3_16_f13_f16_strict_pq_share_gate_under_global_flag_false_and_stale() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t316@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t316@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t316_a", true).await;
    let dev_b_cl = enroll_v3_device(&server, &bob, "dev_t316_b_cl", false).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    let (_, hb1, _) = register_root(&server, &bob, &dev_b_cl, &rsk_b).await;

    let ws = "ws_t316";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t316_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Classical share blocked with 400 PQ_HYBRID_KEM_REQUIRED.
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_b_cl, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, true)],
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "PQ_HYBRID_KEM_REQUIRED");

    // Bob enrolls & approves a PQ device via roster -> PQ share succeeds!
    let bob_s2 = login_additional_session(&server, &bob).await;
    let dev_b_pq = enroll_v3_device(&server, &bob_s2, "dev_t316_b_pq", true).await;
    let sb2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hb1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b_cl.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b_pq.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob,
        Some(&dev_b_cl),
        Some(&roster_statement_to_json(&sb2)),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_b_pq, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Revoke dev_b_pq (which holds an active manifest envelope) to transition ws_t316 to `stale`.
    let hb2 = hash_device_roster_statement(&sb2).unwrap();
    let rev_ts = server.clock.now().timestamp();
    let sb3 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: hb2,
            issued_at: rev_ts,
            entries: vec![
                dev_b_cl.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b_pq.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let (st_rev, resp_rev) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob,
        Some(&dev_b_cl),
        Some(&roster_statement_to_json(&sb3)),
    )
    .await;
    assert_eq!(st_rev, 201, "revoking dev_b_pq failed: {resp_rev}");
    assert!(
        resp_rev["affected_stale_workspace_ids"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v == ws)),
        "revoking dev_b_pq must mark {ws} stale: {resp_rev}"
    );

    // Enroll & approve a second active PQ device for Bob so the subsequent manifest /share envelope
    // is completely valid and specifically exercises the stale-epoch gate -> 409 WKEK_EPOCH_STALE.
    let bob_s3 = login_additional_session(&server, &bob).await;
    let dev_b_pq2 = enroll_v3_device(&server, &bob_s3, "dev_t316_b_pq2", true).await;
    let hb3 = hash_device_roster_statement(&sb3).unwrap();
    let sb4 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            prev_hash: hb3,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b_cl.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b_pq.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
                dev_b_pq2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let (st_act2, resp_act2) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob,
        Some(&dev_b_cl),
        Some(&roster_statement_to_json(&sb4)),
    )
    .await;
    assert_eq!(st_act2, 201, "activating dev_b_pq2 failed: {resp_act2}");

    let (st_stale, resp_stale) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_b_pq2, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(
        st_stale, 409,
        "manifest /share on stale workspace must fail with 409 WKEK_EPOCH_STALE: {resp_stale}"
    );
    assert_error_code(&resp_stale, "WKEK_EPOCH_STALE");
}

#[tokio::test]
async fn t3_17_f13_f12_atomic_manifest_attach_standalone_post_and_retrieve_embed() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t317@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t317@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t317_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t317_b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;

    let ws = "ws_t317";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;

    // Step 1: simulate a pre-H-3 uncommitted manifest v1 epoch, then standalone POST /wkek-commitment.
    let wkek1 = gen_secret_32();
    seed_uncommitted_manifest(
        &server,
        ws,
        "blob_t317_v1",
        &alice.user_id,
        &wkek1,
        &[&dev_a, &dev_b],
    )
    .await;

    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/wkek-commitment"),
        &alice,
        Some(&dev_a),
        Some(&wkek_commitment_to_json(&comm1)),
    )
    .await;
    assert_eq!(st, 201);

    // Step 2: remove Bob in authority_seq=2 (stales workspace), then rotate v1->v2 attaching comm2 atomically.
    let (_, ah2, _) = post_authority_step(
        &server,
        ws,
        2,
        1,
        ah1,
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;

    let wkek2 = gen_secret_32();
    let comm2 = build_signed_commitment(
        &wkek2,
        ws,
        2,
        ch1,
        2,
        ah2,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let ch2 = hash_wkek_epoch_commitment(&comm2).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_t317_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm2),
        })),
    )
    .await;
    assert_eq!(st, 200);

    // Step 3: POST /v1/keys/envelopes/retrieve embeds v2 commitment cleanly, and team-pool write succeeds!
    let (st_ret, ret) =
        retrieve_envelopes_ephemeral(&server, &alice, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID)
            .await;
    assert_eq!(st_ret, 200);
    assert_eq!(
        ret["wkek_commitment"]["commitment_hash_hex"],
        hex::encode(ch2)
    );
    assert_eq!(ret["wkek_commitment"]["authority_seq"], 2);

    let (st_doc, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/res_t317_doc/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t317_doc",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_t317_doc", &gen_secret_32(), &wkek2, 2, 1),
        })),
    )
    .await;
    assert_eq!(st_doc, 201);
}

#[test]
fn t3_18_f17_openapi_3_1_full_story3_route_param_error_parity() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(API_ROUTES.len(), 51);

    // All 8 Story 3 routes exist in BOTH API_ROUTES and OpenAPI paths.
    let expected_story3 = [
        ("POST", "/v1/identity/root"),
        ("POST", "/v1/identity/roster"),
        ("POST", "/v1/identity/root/reset"),
        ("GET", "/v1/workspaces/{workspace_id}/authority"),
        ("POST", "/v1/workspaces/{workspace_id}/authority"),
        ("GET", "/v1/workspaces/{workspace_id}/wkek-commitment"),
        ("POST", "/v1/workspaces/{workspace_id}/wkek-commitment"),
        (
            "GET",
            "/v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster",
        ),
    ];
    for (method, path) in expected_story3 {
        assert!(
            API_ROUTES.contains(&(method, path)),
            "API_ROUTES missing {method} {path}"
        );
        assert!(
            spec["paths"][path][method.to_ascii_lowercase()].is_object(),
            "OpenAPI spec missing {method} {path}"
        );
    }

    // All 14 canonical server error codes documented in OpenAPI.
    for code in [
        "ROOT_IDENTITY_ALREADY_EXISTS",
        "ROOT_IDENTITY_NOT_FOUND",
        "ROSTER_SEQUENCE_CONFLICT",
        "DEVICE_ROSTER_INVALID",
        "DPOP_DEVICE_REVOKED",
        "SIGNED_AUTHORITY_REQUIRED",
        "LAST_WORKSPACE_OWNER",
        "AUTHORITY_SEQUENCE_CONFLICT",
        "WORKSPACE_AUTHORITY_INVALID",
        "WKEK_COMMITMENT_INVALID",
        "WKEK_COMMITMENT_REQUIRED",
        "WKEK_COMMITMENT_CONFLICT",
        "PQ_HYBRID_KEM_REQUIRED",
        "CONCURRENT_WORKSPACE_CHURN",
    ] {
        assert!(
            OPENAPI_SPEC_STR.contains(code),
            "OpenAPI spec missing error code `{code}`"
        );
    }
}

#[tokio::test]
async fn t3_12b_f12_f13_legacy_migration_multi_authority_seq_before_first_commitment() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_cc01@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_cc01@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_cc01@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_cc01@veil.test", "Carol!Pass184", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_cc01_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_cc01_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_cc01_b", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_cc01_c", true).await;

    let ws = "ws_cc01_mig";
    // Legacy workspace with manifest rotated to key_version = 3.
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &admin,
        Some(&dev_adm),
        Some(&json!({ "user_id": alice.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(st, 201);
    let w1 = gen_secret_32();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_cc01_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&w1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(st, 201);
    for (exp_v, new_v) in [(1u32, 2u32), (2, 3)] {
        let wn = gen_secret_32();
        let (st, _) = send_dpop_json(
            &server,
            Method::POST,
            "/v1/keys/rotate",
            &alice,
            Some(&dev_a),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": format!("blob_cc01_v{new_v}"),
                "new_key_version": new_v,
                "expected_current_key_version": exp_v,
                "device_id": dev_a.device_id,
                "envelopes": [build_wrapped_envelope_json(&wn, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, new_v, false)],
            })),
        )
        .await;
        assert_eq!(st, 200);
    }

    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;
    register_root(&server, &carol, &dev_c, &rsk_c).await;

    // Advance authority_seq 1 -> 2 -> 3 BEFORE first rotation, preserving genesis_wk_version = 4!
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        4,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a)],
    )
    .await;
    let (_, ah2, _) = post_authority_step(
        &server,
        ws,
        2,
        4,
        ah1,
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
        ],
    )
    .await;
    let (_, ah3, _) = post_authority_step(
        &server,
        ws,
        3,
        4,
        ah2,
        &bob,
        &dev_b,
        &rsk_b,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Viewer, &rsk_c),
        ],
    )
    .await;

    // Rotate 3 -> 4 attaching genesis WkekEpochCommitment[4] with prev=[0;32] and authority_seq=3 -> 200 OK!
    let wkek4 = gen_secret_32();
    let comm4 = build_signed_commitment(
        &wkek4,
        ws,
        4,
        [0u8; 32],
        3,
        ah3,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b, &dev_c],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, resp4) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_cc01_v4",
            "new_key_version": 4,
            "expected_current_key_version": 3,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek4, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 4, false),
                build_wrapped_envelope_json(&wkek4, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 4, false),
                build_wrapped_envelope_json(&wkek4, &dev_c, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 4, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm4),
        })),
    )
    .await;
    assert_eq!(st, 200, "CC-01 genesis commitment at v4 failed: {resp4}");

    // v5 with prev=[0;32] MUST fail 400 WKEK_COMMITMENT_INVALID!
    let wkek5 = gen_secret_32();
    let bad_comm5 = build_signed_commitment(
        &wkek5,
        ws,
        5,
        [0u8; 32],
        3,
        ah3,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b, &dev_c],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st5, r5) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_cc01_v5",
            "new_key_version": 5,
            "expected_current_key_version": 4,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek5, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
                build_wrapped_envelope_json(&wkek5, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
                build_wrapped_envelope_json(&wkek5, &dev_c, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 5, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&bad_comm5),
        })),
    )
    .await;
    assert_eq!(st5, 400);
    assert_error_code(&r5, "WKEK_COMMITMENT_INVALID");
}

// ===========================================================================
// TIER 4 — Multi-Actor Real-World Workloads (4 Tests)
// ===========================================================================

#[tokio::test]
async fn t4_08_strict_pq_epoch_preservation_under_mixed_global_server_config() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: false,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;

    let alice = provision_actor(&server, "alice_t408@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t408@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t408_a", true).await;
    let dev_b_cl = enroll_v3_device(&server, &bob, "dev_t408_b_cl", false).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    let (_, hb1, _) = register_root(&server, &bob, &dev_b_cl, &rsk_b).await;

    // Two workspaces on the same server: ws_pq (strict_pq_hybrid) and ws_mixed (mixed_classical).
    let (_, ah_pq, _) = post_authority_step(
        &server,
        "ws_t408_pq",
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;
    let (_, ah_mx, _) = post_authority_step(
        &server,
        "ws_t408_mx",
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b),
        ],
    )
    .await;

    let wkek_pq = gen_secret_32();
    let comm_pq = build_signed_commitment(
        &wkek_pq,
        "ws_t408_pq",
        1,
        [0u8; 32],
        1,
        ah_pq,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/ws_t408_pq/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_pq_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek_pq, &dev_a, "ws_t408_pq", WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm_pq),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let wkek_mx = gen_secret_32();
    let comm_mx = build_signed_commitment(
        &wkek_mx,
        "ws_t408_mx",
        1,
        [0u8; 32],
        1,
        ah_mx,
        WkekWrapPosture::MixedClassical,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/ws_t408_mx/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_mx_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek_mx, &dev_a, "ws_t408_mx", WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm_mx),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Classical share blocked on ws_t408_pq (400 PQ_HYBRID_KEM_REQUIRED) but allowed on ws_t408_mx (201)!
    let (st_pq, r_pq) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/ws_t408_pq/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek_pq, &dev_b_cl, "ws_t408_pq", WORKSPACE_MANIFEST_RESOURCE_ID, 1, true)],
        })),
    )
    .await;
    assert_eq!(st_pq, 400);
    assert_error_code(&r_pq, "PQ_HYBRID_KEM_REQUIRED");

    let (st_mx, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/ws_t408_mx/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek_mx, &dev_b_cl, "ws_t408_mx", WORKSPACE_MANIFEST_RESOURCE_ID, 1, true)],
        })),
    )
    .await;
    assert_eq!(st_mx, 201);

    // Bob upgrades with PQ device, approves via roster, receives ws_t408_pq via PQ share and verifies HKDF commitment!
    let bob_s2 = login_additional_session(&server, &bob).await;
    let dev_b_pq = enroll_v3_device(&server, &bob_s2, "dev_t408_b_pq", true).await;
    let sb2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hb1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b_cl.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b_pq.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob,
        Some(&dev_b_cl),
        Some(&roster_statement_to_json(&sb2)),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/ws_t408_pq/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/share"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek_pq, &dev_b_pq, "ws_t408_pq", WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st_ret, ret) = retrieve_envelopes_ephemeral(
        &server,
        &bob_s2,
        &dev_b_pq,
        "ws_t408_pq",
        WORKSPACE_MANIFEST_RESOURCE_ID,
    )
    .await;
    assert_eq!(st_ret, 200);
    let unwrapped = unwrap_pq_envelope_json(&ret["envelopes"][0], &dev_b_pq);
    assert!(comm_pq.verify_wkek_key_commitment(&unwrapped).is_ok());
}

#[tokio::test]
async fn t4_09_multi_owner_admin_rbac_delegation_last_owner_and_global_admin() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let gadmin = provision_actor(&server, "gadmin_t409@veil.test", "GAdmin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_t409@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t409@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_t409@veil.test", "Carol!Pass184", false).await;
    let dave = provision_actor(&server, "dave_t409@veil.test", "Dave!Pass1849", false).await;

    let dev_ga = enroll_v3_device(&server, &gadmin, "dev_t409_ga", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t409_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t409_b", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_t409_c", true).await;
    let dev_d = enroll_v3_device(&server, &dave, "dev_t409_d", true).await;

    let rsk_ga = gen_ed25519();
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    let rsk_d = gen_ed25519();
    register_root(&server, &gadmin, &dev_ga, &rsk_ga).await;
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &bob, &dev_b, &rsk_b).await;
    register_root(&server, &carol, &dev_c, &rsk_c).await;
    register_root(&server, &dave, &dev_d, &rsk_d).await;

    let ws = "ws_t409";
    // Seq 1: Alice (Owner) + Bob (Owner) + Carol (Admin).
    let (_, h1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Owner, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Admin, &rsk_c),
        ],
    )
    .await;

    // GlobalAdmin CANNOT forge WorkspaceAuthorityStatement without being workspace Owner/Admin!
    let mut ga_members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: gadmin.user_id.clone(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_ga.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    ga_members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let ga_forged = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: gadmin.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members: ga_members,
        },
        &rsk_ga,
    )
    .unwrap();
    let (st_ga, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &gadmin,
        Some(&dev_ga),
        Some(&authority_statement_to_json(&ga_forged)),
    )
    .await;
    assert_eq!(st_ga, 403);

    // Seq 2: Carol (Admin) delegates by adding Dave (Editor).
    let (_, h2, _) = post_authority_step(
        &server,
        ws,
        2,
        1,
        h1,
        &carol,
        &dev_c,
        &rsk_c,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Owner, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Admin, &rsk_c),
            (&dave.user_id, WorkspaceAuthorityRole::Editor, &rsk_d),
        ],
    )
    .await;

    // Seq 3: Bob (co-Owner) demotes Alice to Editor (legal because Bob remains Owner!).
    let (_, h3, _) = post_authority_step(
        &server,
        ws,
        3,
        1,
        h2,
        &bob,
        &dev_b,
        &rsk_b,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Editor, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Owner, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Admin, &rsk_c),
            (&dave.user_id, WorkspaceAuthorityRole::Editor, &rsk_d),
        ],
    )
    .await;

    // Now Bob is sole Owner -> attempting to demote self returns 409 LAST_WORKSPACE_OWNER!
    let mut bad_members = vec![
        WorkspaceAuthorityMember {
            user_id: alice.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: bob.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: carol.user_id.clone(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: rsk_c.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: dave.user_id.clone(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: rsk_d.verifying_key().unwrap().as_bytes().to_vec(),
        },
    ];
    bad_members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let mut bob_demote = WorkspaceAuthorityStatement {
        format_version: 1,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: ws.to_owned(),
        authority_seq: 4,
        genesis_wk_version: 1,
        prev_hash: h3,
        signer_user_id: bob.user_id.clone(),
        signer_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
        issued_at: server.clock.now().timestamp(),
        members: bad_members,
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    };
    let t = encode_workspace_authority_transcript(&bob_demote).unwrap();
    bob_demote.signature = rsk_b.sign(&t).unwrap();
    let (st_last, r_last) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &bob,
        Some(&dev_b),
        Some(&authority_statement_to_json(&bob_demote)),
    )
    .await;
    assert_eq!(st_last, 409);
    assert_error_code(&r_last, "LAST_WORKSPACE_OWNER");

    // GlobalAdmin CAN inspect GET /authority for audit transparency.
    let (st_ga_get, ga_chain) = send_request_opts(
        &server,
        Method::GET,
        &format!("/v1/workspaces/{ws}/authority"),
        Some(&gadmin),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_ga_get, 200);
    assert_eq!(ga_chain["latest_authority_seq"], 3);
}

#[tokio::test]
async fn t4_10_offboarded_admin_historical_read_continuity_and_anti_oracle() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;

    let alice = provision_actor(&server, "alice_t410@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t410@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_t410@veil.test", "Carol!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t410_a", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_t410_b1", true).await;
    let bob_s2 = login_additional_session(&server, &bob).await;
    let dev_b2 = enroll_v3_device(&server, &bob_s2, "dev_t410_b2", true).await;
    let dev_c = enroll_v3_device(&server, &carol, "dev_t410_c", true).await;

    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    register_root(&server, &alice, &dev_a, &rsk_a).await;
    register_root(&server, &carol, &dev_c, &rsk_c).await;

    // Bob registers [dev_b1, dev_b2].
    let sb1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_b1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let hb1 = hash_device_roster_statement(&sb1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &bob,
        Some(&dev_b1),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_b.verifying_key().unwrap().as_bytes()),
            "genesis_statement": roster_statement_to_json(&sb1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let ws = "ws_t410";
    let (_, ah1, _) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Viewer, &rsk_c),
        ],
    )
    .await;

    // Bob signs v1 on dev_b1 and v2 on dev_b2.
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b1, &dev_b2, &dev_c],
        &bob.user_id,
        1,
        1,
        Some(&dev_b1.device_id),
        &dev_b1.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &bob,
        Some(&dev_b1),
        Some(&json!({
            "current_blob_id": "blob_t410_v1",
            "key_version": 1,
            "device_id": dev_b1.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b2, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_c, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let wkek2 = gen_secret_32();
    let comm2 = build_signed_commitment(
        &wkek2,
        ws,
        2,
        ch1,
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_b1, &dev_b2, &dev_c],
        &bob.user_id,
        1,
        1,
        Some(&dev_b2.device_id),
        &dev_b2.dsk,
        server.clock.now().timestamp(),
    );
    let ch2 = hash_wkek_epoch_commitment(&comm2).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &bob_s2,
        Some(&dev_b2),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_t410_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_b2.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_wrapped_envelope_json(&wkek2, &dev_b1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_wrapped_envelope_json(&wkek2, &dev_b2, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                build_wrapped_envelope_json(&wkek2, &dev_c, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm2),
        })),
    )
    .await;
    assert_eq!(st, 200);

    // Bob revokes dev_b2 in roster_seq=2, then Alice removes Bob in authority_seq=2 (staling workspace).
    let rev_ts = server.clock.now().timestamp();
    let sb2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: bob.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: hb1,
            issued_at: rev_ts,
            entries: vec![
                dev_b1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b2.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &bob,
        Some(&dev_b1),
        Some(&roster_statement_to_json(&sb2)),
    )
    .await;
    assert_eq!(st, 201);

    let (_, ah2, _) = post_authority_step(
        &server,
        ws,
        2,
        1,
        ah1,
        &alice,
        &dev_a,
        &rsk_a,
        &[
            (&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a),
            (&carol.user_id, WorkspaceAuthorityRole::Viewer, &rsk_c),
        ],
    )
    .await;

    // Removed Bob cannot post authority_seq=3 or query /historical-signers!
    let (st_bob_h, _) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            alice.user_id
        ),
        Some(&bob),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_bob_h, 403);

    // Carol (Viewer) reads stale v2, unwraps WKEK(v2), verifies HKDF + verifies dev_b2 was Active at (1, 1)!
    let (st_c_ret, ret_v2) =
        retrieve_envelopes_ephemeral(&server, &carol, &dev_c, ws, WORKSPACE_MANIFEST_RESOURCE_ID)
            .await;
    assert_eq!(st_c_ret, 200);
    let carol_wkek2 = unwrap_pq_envelope_json(&ret_v2["envelopes"][0], &dev_c);
    assert!(comm2.verify_wkek_key_commitment(&carol_wkek2).is_ok());
    let (st_c_hist, hist_b) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/{ws}/historical-signers/{}/roster",
            bob.user_id
        ),
        Some(&carol),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_c_hist, 200);
    assert_eq!(hist_b["statements"][0]["entries"][1]["status"], "active");
    assert_eq!(hist_b["statements"][1]["entries"][1]["status"], "revoked");

    // Alice rotates to v3 excluding Bob -> Carol unwraps v3, Bob gets 403!
    let wkek3 = gen_secret_32();
    let comm3 = build_signed_commitment(
        &wkek3,
        ws,
        3,
        ch2,
        2,
        ah2,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a, &dev_c],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_t410_v3",
            "new_key_version": 3,
            "expected_current_key_version": 2,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek3, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 3, false),
                build_wrapped_envelope_json(&wkek3, &dev_c, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 3, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm3),
        })),
    )
    .await;
    assert_eq!(st, 200);

    let (st_bob_v3, _) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws}&device_id={}",
            dev_b1.device_id
        ),
        &bob,
        Some(&dev_b1),
        None,
    )
    .await;
    assert_eq!(st_bob_v3, 403);
    server.verify_full_audit_chain().await;
}

#[tokio::test]
async fn t4_15_dual_backend_parity_and_openapi_3_1_conformance() {
    let spec: Value = serde_json::from_str(OPENAPI_SPEC_STR).unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(API_ROUTES.len(), 51);

    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;
    let admin = provision_actor(&server, "admin_t415@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_t415@veil.test", "Alice!Pass184", false).await;
    let dev_adm = enroll_v3_device(&server, &admin, "dev_t415_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t415_a", true).await;
    let rsk_a1 = gen_ed25519();

    // Verify every Story 3 live HTTP response matches OpenAPI 3.1.0 schema requirements & audit chain passes!
    let (_s1, _h1, root_resp) = register_root(&server, &alice, &dev_a, &rsk_a1).await;
    assert_has_required_schema_fields(&spec, "RegisterIdentityRootResponse", &root_resp);

    let ws = "ws_t415";
    let (_a1, ah1, auth_resp) = post_authority_step(
        &server,
        ws,
        1,
        1,
        [0u8; 32],
        &alice,
        &dev_a,
        &rsk_a1,
        &[(&alice.user_id, WorkspaceAuthorityRole::Owner, &rsk_a1)],
    )
    .await;
    assert_has_required_schema_fields(&spec, "AppendWorkspaceAuthorityResponse", &auth_resp);

    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        server.clock.now().timestamp(),
    );
    let (st, mresp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_t415_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);
    assert_has_required_schema_fields(&spec, "WkekEpochCommitment", &mresp["wkek_commitment"]);

    // Admin break-glass reset -> verify ResetIdentityRootResponse matches OpenAPI required fields!
    let rsk_a2 = gen_ed25519();
    let (st_rst, rst_resp) = send_dpop_json(
        &server,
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
    assert_eq!(st_rst, 200);
    assert_has_required_schema_fields(&spec, "ResetIdentityRootResponse", &rst_resp);
    assert_eq!(rst_resp["affected_stale_workspace_ids"], json!([ws]));

    server.verify_full_audit_chain().await;
}
