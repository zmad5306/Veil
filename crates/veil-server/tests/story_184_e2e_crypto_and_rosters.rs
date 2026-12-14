//! Opaque-box 4-tier E2E test suite for ADR-005 Story 3 (GitHub Issue #184) — Part 1:
//! - Direct `veil_core::crypto` canonical codecs, verifiers, `SAS`, Recovery Key `HKDF`/Bech32m,
//!   `EnvelopeScope::IdentityRoot = 3`, and ephemeral `RSK` memory hygiene (F1–F5)
//! - `VEIL_REQUIRE_SIGNED_ROSTERS` fail-closed configuration & runtime gating (F8)
//! - `POST /v1/identity/root`, `POST /v1/identity/roster` & scoped `pending_approval` `DPoP` (F9–F10)
//! - Admin break-glass `POST /v1/identity/root/reset` & historical preservation (F11)
//! - Updated enroll / `GET /v1/devices` / `/users/{uid}/devices/public-keys` / `PendingApproval` guards (F15)
//! - Cross-feature pairwise (`t3_*`) and multi-actor real-world workloads (`t4_*`).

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

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use veil_core::crypto::{
    CipherSuite, ClientKeyPair, CryptoError, DEVICE_PAIRING_SAS_DOMAIN, DEVICE_ROSTER_HASH_DOMAIN,
    DEVICE_ROSTER_STATEMENT_DOMAIN, DeviceRosterEntry, DeviceRosterStatement, Ed25519Signature,
    Ed25519SigningKey, Ed25519VerifyingKey, EnvelopeScope, HybridClientKeyPair,
    IDENTITY_SAS_DOMAIN, KEY_ENVELOPE_VERSION, KeyWrapAlgorithm, MemoryLockPolicy, PurgeRegistry,
    RECOVERY_KEY_BECH32M_HRP, RECOVERY_ROOT_SEED_HKDF_SALT, RosterDeviceStatus, RosterKemAlgorithm,
    SecretBuffer, SigningAlgorithm, UnsignedDeviceRosterStatement, UnsignedWkekEpochCommitment,
    UnsignedWorkspaceAuthorityStatement, WKEK_EPOCH_COMMITMENT_DOMAIN,
    WKEK_EPOCH_COMMITMENT_HASH_DOMAIN, WKEK_KEY_COMMITMENT_INFO_PREFIX, WKEK_KEY_COMMITMENT_SALT,
    WKEK_RECIPIENT_ROSTER_DOMAIN, WORKSPACE_AUTHORITY_HASH_DOMAIN,
    WORKSPACE_AUTHORITY_STATEMENT_DOMAIN, WkekEpochCommitment, WkekRecipientDevice,
    WkekWrapPosture, WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceAuthorityStatement,
    WorkspaceFileKeyEnvelope, WrapOptions, WrappedKeyEnvelope, X25519PublicKey,
    compute_device_pairing_digest, compute_device_pairing_sas, compute_identity_sas,
    compute_identity_sas_digest, compute_recipient_devices_hash, compute_wkek_key_commitment,
    decode_device_roster_transcript, decode_recovery_key_bech32m,
    decode_wkek_epoch_commitment_transcript, decode_workspace_authority_transcript,
    derive_recovery_ed25519_key, derive_recovery_root_seed, encode_base32_rfc4648,
    encode_device_roster_transcript, encode_recovery_key_bech32m,
    encode_wkek_epoch_commitment_transcript, encode_workspace_authority_transcript, format_sas_8x4,
    generate_recovery_key, hash_device_roster_statement, hash_wkek_epoch_commitment,
    hash_workspace_authority_statement, sha256_digest, sign_device_roster_statement,
    sign_wkek_epoch_commitment, sign_workspace_authority_statement, unwrap_key_hybrid,
    verify_device_pairing_digest, verify_device_pairing_sas, verify_device_roster_chain,
    verify_device_roster_statement, verify_device_roster_transition, verify_sas_constant_time,
    verify_wkek_epoch_commitment, verify_wkek_epoch_commitment_transition,
    verify_wkek_key_commitment, verify_workspace_authority_chain,
    verify_workspace_authority_statement, verify_workspace_authority_transition,
    wrap_key_hybrid_with_options, wrap_key_with_options,
};
use veil_core::dpop::{
    DEVICE_SELF_POP_KEM_ALG_X25519, DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
    build_device_self_pop_transcript, build_http_dpop_transcript, canonicalize_dpop_path_and_query,
};
use veil_core::{CoreError, UserId, WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId};

use veil_server::audit::verify_audit_chain;
use veil_server::capability::ExchangeSessionManager;
use veil_server::config::{Argon2Config, DEFAULT_MAX_DEVICES_PER_USER, ServerConfig};
use veil_server::dpop::{DEVICE_ID_HEADER, DPOP_HEADER, InMemoryDpopNonceStore};
use veil_server::http::{AppState, BOOTSTRAP_TOKEN_HEADER, STEP_UP_HEADER, build_router};
use veil_server::policy::{WorkspaceRole, WorkspaceRoleAssignment};
use veil_server::store::{
    AuditStore, Clock, InMemoryAuditStore, InMemoryIdentityStore, InMemoryPolicyStore, PolicyStore,
    TestClock,
};

const BOOTSTRAP_TOKEN: &str = "bootstrap-story184-e2e-crypto-rosters-0123456789abcdef";

/// Ed25519 group order `L` in little-endian encoding (used to craft malleable `S' = S + L`).
const ED25519_GROUP_ORDER_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// All 8 small-order Ed25519 torsion points (`order 1, 2, 4, 8`) + non-canonical `y >= 2^255 - 19`.
const BAD_ED25519_PUBLIC_KEYS: [[u8; 32]; 11] = [
    // Order-4 point (sign bit 0): y = 0.
    [0x00; 32],
    // Identity point (order 1): y = 1.
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // Order-4 point (sign bit 1 conjugate): y = 0, sign bit = 1.
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    // Order-2 point: y = -1 mod p = 2^255 - 20.
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Order-8 point (k=1, sign bit 0).
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    // Order-8 point (k=7, sign bit 1 conjugate).
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    // Order-8 point (k=3, sign bit 0).
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // Order-8 point (k=5, sign bit 1 conjugate).
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    // Exact non-canonical boundary: y = p = 2^255 - 19.
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Non-canonical y = 2^255 - 16 (>= p = 2^255 - 19).
    [
        0xf0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Non-canonical all-0xFF.
    [0xff; 32],
];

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
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for Story184TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl Story184TestServer {
    async fn spawn(opts: ServerOpts) -> Self {
        let cfg = Arc::new(build_test_config(opts));
        let clock = Arc::new(TestClock::new(
            DateTime::from_timestamp(1_770_000_000, 0).expect("valid ts"),
        ));
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let (identity, policy, key_vault) =
            InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
        let policy_store = Arc::new(policy);
        let audit_store = Arc::new(InMemoryAuditStore::new());
        let state = AppState::with_all_stores_and_dpop(
            cfg,
            Arc::new(identity),
            policy_store.clone(),
            Arc::new(key_vault),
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
            handle,
        }
    }

    async fn verify_full_audit_chain(&self) -> Vec<veil_server::AuditLogEntry> {
        let entries = self
            .audit_store
            .list_audit_entries(None)
            .await
            .expect("list audit entries");
        assert!(
            verify_audit_chain(&entries).is_ok(),
            "audit chain verification failed"
        );
        entries
    }
}

fn base_config_env() -> HashMap<String, String> {
    HashMap::from([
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
    ])
}

fn build_test_config(opts: ServerOpts) -> ServerConfig {
    let mut env = base_config_env();
    env.insert(
        "VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(),
        opts.require_signed_rosters.to_string(),
    );
    env.insert(
        "VEIL_REQUIRE_DEVICE_POP".to_owned(),
        opts.require_device_pop.to_string(),
    );
    env.insert(
        "VEIL_REQUIRE_PQ_HYBRID_KEM".to_owned(),
        opts.require_pq_hybrid_kem.to_string(),
    );
    env.insert(
        "VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION".to_owned(),
        "true".to_owned(),
    );
    let mut cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).expect("valid test config");
    cfg.argon2 = Argon2Config::fast_for_tests();
    cfg.auth_rate_limit_max_requests = 10_000;
    cfg
}

struct Actor {
    username: String,
    password: String,
    user_id: String,
    access_token: String,
    refresh_token: String,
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
    status: String,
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

fn make_pq_roster_entry(
    device_id: &str,
    status: RosterDeviceStatus,
    enrolled_at: i64,
    revoked_at: Option<i64>,
) -> (DeviceRosterEntry, HybridClientKeyPair, Ed25519SigningKey) {
    let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = gen_ed25519();
    let entry = DeviceRosterEntry {
        device_id: device_id.to_owned(),
        status,
        kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: *kp.public_key().x25519.as_bytes(),
        public_key_mlkem: kp.public_key().ml_kem_768.as_bytes().to_vec(),
        device_signing_pk: *dsk.verifying_key().unwrap().as_bytes(),
        enrolled_at,
        revoked_at,
    };
    (entry, kp, dsk)
}

fn make_classical_roster_entry(
    device_id: &str,
    status: RosterDeviceStatus,
    enrolled_at: i64,
    revoked_at: Option<i64>,
) -> (DeviceRosterEntry, ClientKeyPair, Ed25519SigningKey) {
    let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = gen_ed25519();
    let entry = DeviceRosterEntry {
        device_id: device_id.to_owned(),
        status,
        kem_algorithm: RosterKemAlgorithm::X25519,
        public_key_x25519: *kp.public_key().as_bytes(),
        public_key_mlkem: Vec::new(),
        device_signing_pk: *dsk.verifying_key().unwrap().as_bytes(),
        enrolled_at,
        revoked_at,
    };
    (entry, kp, dsk)
}

fn make_malleable_signature(sig: &Ed25519Signature) -> Ed25519Signature {
    let mut bytes = *sig.as_bytes();
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(bytes[32 + i]) + u16::from(ED25519_GROUP_ORDER_L_LE[i]) + carry;
        bytes[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    Ed25519Signature::from_bytes(bytes)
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
            .expect("bootstrap admin");
        assert_eq!(resp.status().as_u16(), 201);
    } else {
        let resp = server
            .client
            .post(format!("{}/v1/auth/register", server.base_url))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .expect("register user");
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
    let login_json: Value = login.json().await.expect("login json");
    let user_id = login_json["user_id"].as_str().unwrap().to_owned();
    let access_token = login_json["access_token"].as_str().unwrap().to_owned();
    let refresh_token = login_json["refresh_token"].as_str().unwrap().to_owned();

    let enroll = server
        .client
        .post(format!("{}/v1/auth/totp/enroll", server.base_url))
        .header("authorization", format!("Bearer {access_token}"))
        .json(&json!({ "current_password": password }))
        .send()
        .await
        .expect("totp enroll");
    assert_eq!(enroll.status().as_u16(), 200);
    let enroll_json: Value = enroll.json().await.expect("totp enroll json");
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
        username: username.to_owned(),
        password: password.to_owned(),
        user_id,
        access_token,
        refresh_token,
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
    let login_json: Value = login.json().await.expect("login json");
    let user_id = login_json["user_id"].as_str().unwrap().to_owned();
    let access_token = login_json["access_token"].as_str().unwrap().to_owned();
    let refresh_token = login_json["refresh_token"].as_str().unwrap().to_owned();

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
    let verify_json: Value = verify.json().await.expect("verify json");
    let step_up_token = verify_json["step_up_token"].as_str().unwrap().to_owned();

    Actor {
        username: actor.username.clone(),
        password: actor.password.clone(),
        user_id,
        access_token,
        refresh_token,
        step_up_token,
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
        status: body["status"].as_str().unwrap().to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_dpop_headers(
    method: &str,
    path_and_query: &str,
    device_id: &str,
    dsk: &Ed25519SigningKey,
    access_token_bytes: &[u8],
    step_up_token_bytes: &[u8],
    body_bytes: &[u8],
    ts_secs: i64,
) -> (String, String) {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let canonical = canonicalize_dpop_path_and_query(path, query).expect("canonical target");
    let ts_ascii = ts_secs.to_string();
    let nonce = Uuid::new_v4().as_bytes().to_vec();
    let nonce_b64url = URL_SAFE_NO_PAD.encode(&nonce);
    let transcript = build_http_dpop_transcript(
        method,
        &canonical,
        device_id,
        &ts_ascii,
        &nonce_b64url,
        access_token_bytes,
        step_up_token_bytes,
        body_bytes,
    );
    let sig = dsk.sign(&transcript).expect("sign dpop");
    let sig_b64url = URL_SAFE_NO_PAD.encode(sig.as_bytes());
    (
        device_id.to_owned(),
        format!("v1.{ts_ascii}.{nonce_b64url}.{sig_b64url}"),
    )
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
        Some(v) => serde_json::to_vec(v).expect("serialize json"),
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
        let ts = server.clock.now().timestamp();
        let (dev_hdr, dpop_hdr) = sign_dpop_headers(
            method.as_str(),
            path_and_query,
            &dev.device_id,
            &dev.dsk,
            access_bytes,
            step_up_bytes,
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

fn unwrap_pq_envelope_json(env: &Value, dev: &DeviceBundle) -> SecretBuffer {
    let DeviceKem::Hybrid(ref kp) = dev.kem else {
        panic!("expected hybrid device");
    };
    let eph: [u8; 32] = BASE64_STANDARD
        .decode(env["ephemeral_public_key_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let kem_ct = BASE64_STANDARD
        .decode(env["kem_ciphertext_b64"].as_str().unwrap())
        .unwrap();
    let nonce: [u8; 12] = BASE64_STANDARD
        .decode(env["nonce_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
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
        ephemeral_public_key: eph.to_vec(),
        kem_ciphertext: Some(kem_ct),
        nonce: nonce.to_vec(),
        wrapped_key_ciphertext: combined_ct,
    };
    unwrap_key_hybrid(&reconstructed, kp, &aad).expect("unwrap hybrid")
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
    .expect("sign wkek commitment")
}

async fn register_root_with_devices(
    server: &Story184TestServer,
    actor: &Actor,
    caller_dev: &DeviceBundle,
    all_active_devs: &[&DeviceBundle],
    rsk: &Ed25519SigningKey,
) -> (DeviceRosterStatement, [u8; 32], Value) {
    let mut entries: Vec<DeviceRosterEntry> = all_active_devs
        .iter()
        .map(|d| d.to_roster_entry(RosterDeviceStatus::Active, None))
        .collect();
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: actor.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries,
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
        Method::POST,
        "/v1/identity/root",
        actor,
        Some(caller_dev),
        Some(&body),
    )
    .await;
    assert_eq!(status, 201, "POST /v1/identity/root failed: {resp}");
    (stmt, stmt_hash, resp)
}

async fn post_genesis_authority(
    server: &Story184TestServer,
    ws: &str,
    owner: &Actor,
    owner_dev: &DeviceBundle,
    owner_rsk: &Ed25519SigningKey,
    extra_members: &[(&str, WorkspaceAuthorityRole, &Ed25519SigningKey)],
    genesis_wk_version: u32,
) -> (WorkspaceAuthorityStatement, [u8; 32]) {
    let mut members = vec![WorkspaceAuthorityMember {
        user_id: owner.user_id.clone(),
        role: WorkspaceAuthorityRole::Owner,
        member_root_pk: owner_rsk.verifying_key().unwrap().as_bytes().to_vec(),
    }];
    if !extra_members.is_empty() {
        let ws_id = WorkspaceId::new(ws).unwrap();
        let existing = server
            .policy_store
            .list_role_assignments(&ws_id, true)
            .await
            .unwrap();
        if existing.is_empty() {
            let owner_uid = UserId::new(&owner.user_id).unwrap();
            server
                .policy_store
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: ws_id,
                    resource_id: None,
                    user_id: owner_uid.clone(),
                    role: WorkspaceRole::Owner,
                    granted_by: owner_uid,
                    granted_at: server.clock.now(),
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
    }
    for (uid, role, rsk) in extra_members {
        members.push(WorkspaceAuthorityMember {
            user_id: (*uid).to_owned(),
            role: *role,
            member_root_pk: rsk.verifying_key().unwrap().as_bytes().to_vec(),
        });
    }
    members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
    let stmt = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 1,
            genesis_wk_version,
            prev_hash: [0u8; 32],
            signer_user_id: owner.user_id.clone(),
            issued_at: server.clock.now().timestamp(),
            members,
        },
        owner_rsk,
    )
    .expect("sign genesis authority");
    let hash = hash_workspace_authority_statement(&stmt).unwrap();
    let (status, resp) = send_dpop_json(
        server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        owner,
        Some(owner_dev),
        Some(&authority_statement_to_json(&stmt)),
    )
    .await;
    assert_eq!(status, 201, "POST authority genesis failed: {resp}");
    (stmt, hash)
}

fn assert_error_code(resp: &Value, expected_code: &str) {
    assert_eq!(
        resp["error"]["code"].as_str(),
        Some(expected_code),
        "unexpected error body: {resp}"
    );
}

// ===========================================================================
// TIER 1 — F1: DeviceRosterStatement Codec, Hash & Strict Verifier (5 Tests)
// ===========================================================================

#[test]
fn t1_f1_roster_genesis_canonical_transcript_hash_and_strict_verify() {
    let rsk = gen_ed25519();
    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let (dev_b, _, _) =
        make_classical_roster_entry("dev_b", RosterDeviceStatus::Active, 1_770_000_002, None);

    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_alice".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_010,
            entries: vec![dev_a, dev_b],
        },
        &rsk,
    )
    .expect("sign genesis roster");

    let transcript = encode_device_roster_transcript(&stmt).expect("encode transcript");
    assert!(transcript.starts_with(DEVICE_ROSTER_STATEMENT_DOMAIN));
    // Verify big-endian format_version (1u16) and sig_alg (1u8) immediately after domain.
    let offset = DEVICE_ROSTER_STATEMENT_DOMAIN.len();
    assert_eq!(&transcript[offset..offset + 2], &1u16.to_be_bytes());
    assert_eq!(transcript[offset + 2], SigningAlgorithm::Ed25519.wire_id());

    // Independent SHA-256(b"veil-v1-device-roster-hash\0" || transcript).
    let mut hasher = Sha256::new();
    hasher.update(DEVICE_ROSTER_HASH_DOMAIN);
    hasher.update(&transcript);
    let expected_hash: [u8; 32] = hasher.finalize().into();

    assert_eq!(hash_device_roster_statement(&stmt).unwrap(), expected_hash);
    assert_eq!(
        verify_device_roster_statement(&stmt).unwrap(),
        expected_hash
    );
    assert_eq!(
        verify_device_roster_transition(None, &stmt).unwrap(),
        expected_hash
    );

    // Round-trip decode.
    let decoded = decode_device_roster_transcript(&transcript, stmt.signature, None).unwrap();
    assert_eq!(decoded, stmt);
}

#[test]
fn t1_f1_roster_multi_step_chain_append_and_revoke_tombstone() {
    let rsk = gen_ed25519();
    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let (dev_b, _, _) =
        make_pq_roster_entry("dev_b", RosterDeviceStatus::Active, 1_770_000_010, None);
    let (dev_c, _, _) =
        make_classical_roster_entry("dev_c", RosterDeviceStatus::Active, 1_770_000_020, None);

    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_chain".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_005,
            entries: vec![dev_a.clone()],
        },
        &rsk,
    )
    .unwrap();
    let h1 = verify_device_roster_transition(None, &s1).unwrap();

    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_chain".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_015,
            entries: vec![dev_a.clone(), dev_b.clone()],
        },
        &rsk,
    )
    .unwrap();
    let h2 = verify_device_roster_transition(Some(&s1), &s2).unwrap();

    let mut dev_a_revoked = dev_a;
    dev_a_revoked.status = RosterDeviceStatus::Revoked;
    dev_a_revoked.revoked_at = Some(1_770_000_025);

    let s3 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_chain".to_owned(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: 1_770_000_025,
            entries: vec![dev_a_revoked.clone(), dev_b, dev_c],
        },
        &rsk,
    )
    .unwrap();
    let h3 = verify_device_roster_transition(Some(&s2), &s3).unwrap();
    assert_eq!(
        verify_device_roster_chain(&[s1, s2, s3.clone()]).unwrap(),
        h3
    );
    assert_eq!(s3.entries[0].status, RosterDeviceStatus::Revoked);
    assert_eq!(s3.entries[0].revoked_at, Some(1_770_000_025));
    assert_eq!(
        s3.entries[0].public_key_x25519,
        dev_a_revoked.public_key_x25519
    );
}

#[test]
fn t1_f1_roster_exact_binary_wire_layout_determinism() {
    let rsk = gen_ed25519();
    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let (dev_b, _, _) = make_classical_roster_entry(
        "dev_b",
        RosterDeviceStatus::Revoked,
        1_770_000_002,
        Some(1_770_000_099),
    );

    let make_stmt = || {
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_det".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_100,
                entries: vec![dev_a.clone(), dev_b.clone()],
            },
            &rsk,
        )
        .unwrap()
    };

    let s_first = make_stmt();
    let s_second = make_stmt();
    let t_first = encode_device_roster_transcript(&s_first).unwrap();
    let t_second = encode_device_roster_transcript(&s_second).unwrap();
    assert_eq!(t_first, t_second);
    assert_eq!(
        hash_device_roster_statement(&s_first).unwrap(),
        hash_device_roster_statement(&s_second).unwrap()
    );
    // Tail of transcript ends with revoked_at tag 0x01 || 1_770_000_099i64 BE.
    let tail = &t_first[t_first.len() - 9..];
    assert_eq!(tail[0], 0x01);
    assert_eq!(&tail[1..9], &1_770_000_099i64.to_be_bytes());
    // Active entry's enrolled_at is followed immediately by 0x00 tag before "dev_b" length.
    let active_enrolled = 1_770_000_001i64.to_be_bytes();
    let pos = t_first
        .windows(8)
        .position(|w| w == active_enrolled)
        .expect("find enrolled_at");
    assert_eq!(t_first[pos + 8], 0x00);
}

#[test]
fn t1_f1_roster_utf8_lexicographical_device_id_order() {
    let rsk = gen_ed25519();
    // Raw UTF-8 byte order: '1'(0x31) < '2'(0x32) < 'A'(0x41) < 'a'(0x61) < 'é'(0xC3 0xA9).
    let ids = ["dev_10", "dev_2", "dev_A", "dev_a", "dev_é"];
    let entries: Vec<DeviceRosterEntry> = ids
        .iter()
        .enumerate()
        .map(|(idx, id)| {
            make_classical_roster_entry(
                id,
                RosterDeviceStatus::Active,
                1_770_000_000 + i64::try_from(idx).unwrap(),
                None,
            )
            .0
        })
        .collect();
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_utf8".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_100,
            entries,
        },
        &rsk,
    )
    .unwrap();
    let hash = verify_device_roster_statement(&stmt).unwrap();
    assert_eq!(verify_device_roster_transition(None, &stmt).unwrap(), hash);
}

#[test]
fn t1_f1_roster_new_root_generation_starts_fresh_seq_1() {
    let rsk_gen2 = gen_ed25519();
    let (dev_gen2, _, _) =
        make_pq_roster_entry("dev_gen2", RosterDeviceStatus::Active, 1_770_000_500, None);
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_reset".to_owned(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_505,
            entries: vec![dev_gen2],
        },
        &rsk_gen2,
    )
    .unwrap();
    let h = verify_device_roster_transition(None, &stmt).unwrap();
    assert_eq!(h, hash_device_roster_statement(&stmt).unwrap());
}

// ===========================================================================
// TIER 1 — F2: WorkspaceAuthorityStatement Codec & Verifier (5 Tests)
// ===========================================================================

#[test]
fn t1_f2_authority_genesis_statement_hash_and_verify() {
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let stmt = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_alpha".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_010,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Editor,
                    member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
                },
            ],
        },
        &rsk_a,
    )
    .unwrap();

    let transcript = encode_workspace_authority_transcript(&stmt).unwrap();
    assert!(transcript.starts_with(WORKSPACE_AUTHORITY_STATEMENT_DOMAIN));

    let mut hasher = Sha256::new();
    hasher.update(WORKSPACE_AUTHORITY_HASH_DOMAIN);
    hasher.update(&transcript);
    let expected_hash: [u8; 32] = hasher.finalize().into();

    assert_eq!(
        hash_workspace_authority_statement(&stmt).unwrap(),
        expected_hash
    );
    assert_eq!(
        verify_workspace_authority_transition(None, &stmt).unwrap(),
        expected_hash
    );
    assert_eq!(
        decode_workspace_authority_transcript(&transcript, stmt.signature, None).unwrap(),
        stmt
    );
}

#[test]
fn t1_f2_authority_owner_transitions_add_promote_demote_remove() {
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();

    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_tr".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_alice".to_owned(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = verify_workspace_authority_transition(None, &a1).unwrap();

    // Seq 2: Alice adds Bob (Admin) and Carol (Owner).
    let a2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_tr".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_002,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_carol".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rsk_c.verifying_key().unwrap().as_bytes().to_vec(),
                },
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h2 = verify_workspace_authority_transition(Some(&a1), &a2).unwrap();

    // Seq 3: Carol (Owner) demotes Alice to Editor and removes Bob, keeping Carol Owner.
    let a3 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_tr".to_owned(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: h2,
            signer_user_id: "usr_carol".to_owned(),
            issued_at: 1_770_000_003,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Editor,
                    member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_carol".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rsk_c.verifying_key().unwrap().as_bytes().to_vec(),
                },
            ],
        },
        &rsk_c,
    )
    .unwrap();
    let h3 = verify_workspace_authority_transition(Some(&a2), &a3).unwrap();
    assert_eq!(verify_workspace_authority_chain(&[a1, a2, a3]).unwrap(), h3);
}

#[test]
fn t1_f2_authority_admin_manages_non_owner_members() {
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_d = gen_ed25519();
    let pk_a = rsk_a.verifying_key().unwrap().as_bytes().to_vec();
    let pk_b = rsk_b.verifying_key().unwrap().as_bytes().to_vec();
    let pk_d = rsk_d.verifying_key().unwrap().as_bytes().to_vec();

    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_adm".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_b.clone(),
                },
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = verify_workspace_authority_transition(None, &a1).unwrap();

    // Bob (Admin) adds Dave as Editor.
    let a2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_adm".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: "usr_bob".to_owned(),
            issued_at: 1_770_000_002,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_b.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_dave".to_owned(),
                    role: WorkspaceAuthorityRole::Editor,
                    member_root_pk: pk_d.clone(),
                },
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let h2 = verify_workspace_authority_transition(Some(&a1), &a2).unwrap();

    // Bob promotes Dave to Admin.
    let a3 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_adm".to_owned(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: h2,
            signer_user_id: "usr_bob".to_owned(),
            issued_at: 1_770_000_003,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_b.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_dave".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_d,
                },
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let h3 = verify_workspace_authority_transition(Some(&a2), &a3).unwrap();

    // Bob removes Dave.
    let a4 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_adm".to_owned(),
            authority_seq: 4,
            genesis_wk_version: 1,
            prev_hash: h3,
            signer_user_id: "usr_bob".to_owned(),
            issued_at: 1_770_000_004,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a,
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_b,
                },
            ],
        },
        &rsk_b,
    )
    .unwrap();
    let h4 = verify_workspace_authority_transition(Some(&a3), &a4).unwrap();
    assert_eq!(
        verify_workspace_authority_chain(&[a1, a2, a3, a4]).unwrap(),
        h4
    );
}

#[test]
fn t1_f2_authority_migrated_workspace_nonzero_genesis_wk_version() {
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let pk_a = rsk_a.verifying_key().unwrap().as_bytes().to_vec();
    let pk_b = rsk_b.verifying_key().unwrap().as_bytes().to_vec();

    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_mig".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 7,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_alice".to_owned(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: pk_a.clone(),
            }],
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = verify_workspace_authority_transition(None, &a1).unwrap();

    let a2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_mig".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 7,
            prev_hash: h1,
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_002,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a,
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Viewer,
                    member_root_pk: pk_b,
                },
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h2 = verify_workspace_authority_transition(Some(&a1), &a2).unwrap();
    assert_eq!(a2.genesis_wk_version, 7);
    assert_eq!(verify_workspace_authority_chain(&[a1, a2]).unwrap(), h2);
}

#[test]
fn t1_f2_authority_owner_rotates_member_root_pk_after_root_reset() {
    let rsk_a = gen_ed25519();
    let rsk_b1 = gen_ed25519();
    let rsk_b2 = gen_ed25519();
    let pk_a = rsk_a.verifying_key().unwrap().as_bytes().to_vec();

    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_rotpk".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: rsk_b1.verifying_key().unwrap().as_bytes().to_vec(),
                },
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = verify_workspace_authority_transition(None, &a1).unwrap();

    let a2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_rotpk".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_002,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a,
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: rsk_b2.verifying_key().unwrap().as_bytes().to_vec(),
                },
            ],
        },
        &rsk_a,
    )
    .unwrap();
    assert!(verify_workspace_authority_transition(Some(&a1), &a2).is_ok());
}

// ===========================================================================
// TIER 1 — F3: WkekEpochCommitment Codec & HKDF Confirmation (5 Tests)
// ===========================================================================

fn make_pq_recipient(user_id: &str, device_id: &str) -> (WkekRecipientDevice, Ed25519SigningKey) {
    let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = gen_ed25519();
    let rec = WkekRecipientDevice {
        user_id: user_id.to_owned(),
        device_id: device_id.to_owned(),
        kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: *kp.public_key().x25519.as_bytes(),
        public_key_mlkem768: kp.public_key().ml_kem_768.as_bytes().to_vec(),
        device_signing_pk: dsk.verifying_key().unwrap(),
    };
    (rec, dsk)
}

#[test]
fn t1_f3_commitment_genesis_device_signed_and_hkdf_confirmed() {
    let (rec_a, dsk_a) = make_pq_recipient("usr_alice", "dev_a");
    let (rec_b, _) = make_pq_recipient("usr_bob", "dev_b");
    let rec_hash = compute_recipient_devices_hash(&[rec_a, rec_b]).unwrap();
    let wkek = gen_secret_32();
    let auth_hash = [0xaa; 32];

    let key_comm = compute_wkek_key_commitment(
        &wkek,
        "ws_c1",
        1,
        &[0u8; 32],
        1,
        &auth_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();
    verify_wkek_key_commitment(
        &wkek,
        "ws_c1",
        1,
        &[0u8; 32],
        1,
        &auth_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
        &key_comm,
    )
    .unwrap();

    let comm = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_c1".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: auth_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: key_comm,
            issued_at: 1_770_000_010,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_a".to_owned()),
        },
        &dsk_a,
    )
    .unwrap();

    let transcript = encode_wkek_epoch_commitment_transcript(&comm).unwrap();
    assert!(transcript.starts_with(WKEK_EPOCH_COMMITMENT_DOMAIN));

    let mut hasher = Sha256::new();
    hasher.update(WKEK_EPOCH_COMMITMENT_HASH_DOMAIN);
    hasher.update(&transcript);
    let expected_hash: [u8; 32] = hasher.finalize().into();

    assert_eq!(hash_wkek_epoch_commitment(&comm).unwrap(), expected_hash);
    assert_eq!(
        verify_wkek_epoch_commitment(&comm, &dsk_a.verifying_key().unwrap()).unwrap(),
        expected_hash
    );
    assert!(comm.verify_wkek_key_commitment(&wkek).is_ok());
    assert_eq!(
        decode_wkek_epoch_commitment_transcript(&transcript, comm.signature, None).unwrap(),
        comm
    );
}

#[test]
fn t1_f3_commitment_root_signed_epoch_with_roster_seq_zero() {
    let rsk_a = gen_ed25519();
    let (rec_a, _) = make_pq_recipient("usr_alice", "dev_a");
    let rec_hash = compute_recipient_devices_hash(&[rec_a]).unwrap();
    let wkek = gen_secret_32();
    let auth_hash = [0x11; 32];
    let key_comm = compute_wkek_key_commitment(
        &wkek,
        "ws_rsk",
        1,
        &[0u8; 32],
        1,
        &auth_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();

    let comm = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_rsk".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: auth_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: key_comm,
            issued_at: 1_770_000_020,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 0,
            signer_device_id: None,
        },
        &rsk_a,
    )
    .unwrap();
    let h = verify_wkek_epoch_commitment(&comm, &rsk_a.verifying_key().unwrap()).unwrap();
    assert_eq!(
        verify_wkek_epoch_commitment_transition(1, None, &comm, &rsk_a.verifying_key().unwrap())
            .unwrap(),
        h
    );
}

#[test]
fn t1_f3_commitment_chained_epoch_v2_and_chacha20_mixed_classical() {
    let (rec_a, dsk_a) = make_pq_recipient("usr_alice", "dev_a");
    let rec_hash = compute_recipient_devices_hash(&[rec_a]).unwrap();
    let wkek1 = gen_secret_32();
    let wkek2 = gen_secret_32();
    let auth_hash = [0x22; 32];

    let kc1 = compute_wkek_key_commitment(
        &wkek1,
        "ws_ch",
        1,
        &[0u8; 32],
        1,
        &auth_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();
    let c1 = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_ch".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: auth_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: kc1,
            issued_at: 1_770_000_001,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_a".to_owned()),
        },
        &dsk_a,
    )
    .unwrap();
    let h1 = hash_wkek_epoch_commitment(&c1).unwrap();

    let kc2 = compute_wkek_key_commitment(
        &wkek2,
        "ws_ch",
        2,
        &h1,
        1,
        &auth_hash,
        WkekWrapPosture::MixedClassical,
        CipherSuite::ChaCha20Poly1305,
        &rec_hash,
    )
    .unwrap();
    let c2 = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_ch".to_owned(),
            wk_version: 2,
            prev_commitment_hash: h1,
            authority_seq: 1,
            authority_statement_hash: auth_hash,
            wrap_posture: WkekWrapPosture::MixedClassical,
            payload_cipher_suite: CipherSuite::ChaCha20Poly1305,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: kc2,
            issued_at: 1_770_000_002,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_a".to_owned()),
        },
        &dsk_a,
    )
    .unwrap();
    let h2 =
        verify_wkek_epoch_commitment_transition(1, Some(&c1), &c2, &dsk_a.verifying_key().unwrap())
            .unwrap();
    assert_ne!(h1, h2);
    assert!(c2.verify_wkek_key_commitment(&wkek2).is_ok());
}

#[test]
fn t1_f3_recipient_devices_hash_domain_and_field_binding() {
    let (base, _) = make_pq_recipient("usr_alice", "dev_a");
    let h_base = compute_recipient_devices_hash(std::slice::from_ref(&base)).unwrap();

    // Independent domain-separated SHA-256 check.
    let mut manual = Sha256::new();
    manual.update(WKEK_RECIPIENT_ROSTER_DOMAIN);
    manual.update(1u32.to_be_bytes());
    manual.update((base.user_id.len() as u64).to_be_bytes());
    manual.update(base.user_id.as_bytes());
    manual.update((base.device_id.len() as u64).to_be_bytes());
    manual.update(base.device_id.as_bytes());
    manual.update([base.kem_algorithm.wire_id()]);
    manual.update(base.public_key_x25519);
    manual.update((base.public_key_mlkem768.len() as u64).to_be_bytes());
    manual.update(&base.public_key_mlkem768);
    manual.update(base.device_signing_pk.as_bytes());
    let expected: [u8; 32] = manual.finalize().into();
    assert_eq!(h_base, expected);

    // Every single field perturbation yields a distinct hash.
    let mut p_uid = base.clone();
    p_uid.user_id = "usr_alicf".to_owned();
    assert_ne!(compute_recipient_devices_hash(&[p_uid]).unwrap(), h_base);

    let mut p_did = base.clone();
    p_did.device_id = "dev_b".to_owned();
    assert_ne!(compute_recipient_devices_hash(&[p_did]).unwrap(), h_base);

    let mut p_x = base.clone();
    p_x.public_key_x25519[0] ^= 0x01;
    assert_ne!(compute_recipient_devices_hash(&[p_x]).unwrap(), h_base);

    // Flip 1 bit in ML-KEM-768 PK's unconstrained 32-byte FIPS 203 `rho` seed tail
    // (bytes 1152..1184) so the mutated key is 100% deterministically FIPS 203 §7.2 valid.
    let mut p_ml = base.clone();
    p_ml.public_key_mlkem768[1152] ^= 0x01;
    assert_ne!(compute_recipient_devices_hash(&[p_ml]).unwrap(), h_base);

    let other_dsk = gen_ed25519();
    let mut p_dpk = base.clone();
    p_dpk.device_signing_pk = other_dsk.verifying_key().unwrap();
    assert_ne!(compute_recipient_devices_hash(&[p_dpk]).unwrap(), h_base);

    let mut p_alg = base;
    p_alg.kem_algorithm = RosterKemAlgorithm::X25519;
    p_alg.public_key_mlkem768.clear();
    assert_ne!(compute_recipient_devices_hash(&[p_alg]).unwrap(), h_base);
}

#[test]
fn t1_f3_hkdf_commitment_runs_with_locked_secret_buffer_and_constant_time_eq() {
    assert_eq!(WKEK_KEY_COMMITMENT_SALT, b"veil-v1-wkek-commitment-salt");
    assert_eq!(WKEK_KEY_COMMITMENT_SALT.len(), 28);
    assert_eq!(
        WKEK_KEY_COMMITMENT_INFO_PREFIX,
        b"veil-v1-wkek-commitment-info\0"
    );
    assert_eq!(WKEK_KEY_COMMITMENT_INFO_PREFIX.len(), 29);

    let raw_wkek = [0x5a; 32];
    let wkek = SecretBuffer::with_policy(raw_wkek, MemoryLockPolicy::BestEffort).unwrap();
    let prev_hash = [0x12; 32];
    let auth_hash = [0x34; 32];
    let rec_hash = [0x56; 32];

    let actual = compute_wkek_key_commitment(
        &wkek,
        "ws_hkdf",
        3,
        &prev_hash,
        4,
        &auth_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();

    // Independent RFC 5869 HKDF-SHA256 verification.
    let mut info = Vec::new();
    info.extend_from_slice(b"veil-v1-wkek-commitment-info\0");
    info.extend_from_slice(&("ws_hkdf".len() as u64).to_be_bytes());
    info.extend_from_slice(b"ws_hkdf");
    info.extend_from_slice(&3u32.to_be_bytes());
    info.extend_from_slice(&prev_hash);
    info.extend_from_slice(&4u64.to_be_bytes());
    info.extend_from_slice(&auth_hash);
    info.push(WkekWrapPosture::StrictPqHybrid.wire_id());
    info.push(1u8); // CipherSuite::Aes256Gcm wire ID
    info.extend_from_slice(&rec_hash);

    let hk = Hkdf::<Sha256>::new(Some(b"veil-v1-wkek-commitment-salt"), &raw_wkek);
    let mut expected = [0u8; 32];
    hk.expand(&info, &mut expected).unwrap();
    assert_eq!(actual, expected);

    // Must verify cleanly with ConstantTimeEq.
    verify_wkek_key_commitment(
        &wkek,
        "ws_hkdf",
        3,
        &prev_hash,
        4,
        &auth_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
        &expected,
    )
    .unwrap();
}

// ===========================================================================
// TIER 1 — F4: SAS, #124 Pairing Digest & Recovery Key HKDF/Bech32m (5 Tests)
// ===========================================================================

#[test]
fn t1_f4_identity_sas_format_8x4_base32_and_rfc4648_alphabet() {
    let rsk = gen_ed25519();
    let rpk = rsk.verifying_key().unwrap();
    let sas = compute_identity_sas("usr_alice", SigningAlgorithm::Ed25519, rpk.as_bytes()).unwrap();
    assert_eq!(sas.len(), 39);
    let groups: Vec<&str> = sas.split('-').collect();
    assert_eq!(groups.len(), 8);
    for g in &groups {
        assert_eq!(g.len(), 4);
        assert!(
            g.bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)),
            "invalid RFC 4648 Base32 group: {g}"
        );
    }

    // Independent SHA-256(b"veil-v1-identity-sas\0" || len||uid || u8(sig_alg) || len||rpk)[0..20].
    let mut hasher = Sha256::new();
    hasher.update(IDENTITY_SAS_DOMAIN);
    hasher.update(("usr_alice".len() as u64).to_be_bytes());
    hasher.update(b"usr_alice");
    hasher.update([SigningAlgorithm::Ed25519.wire_id()]);
    hasher.update((32u64).to_be_bytes());
    hasher.update(rpk.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let trunc: [u8; 20] = digest[..20].try_into().unwrap();
    assert_eq!(sas, format_sas_8x4(&trunc));
    assert_eq!(
        compute_identity_sas_digest("usr_alice", SigningAlgorithm::Ed25519, rpk.as_bytes())
            .unwrap(),
        digest
    );
    assert!(verify_sas_constant_time(&sas, &sas.to_lowercase()));
    assert_eq!(encode_base32_rfc4648(&trunc).len(), 32);
}

#[test]
fn t1_f4_device_pairing_digest_32b_and_sas_8x4_pq_and_classical() {
    let pq_kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk_pq = gen_ed25519();
    let dpk_pq = dsk_pq.verifying_key().unwrap();
    let digest_pq = compute_device_pairing_digest(
        "usr_alice",
        "dev_pq",
        RosterKemAlgorithm::X25519MlKem768,
        pq_kp.public_key().x25519.as_bytes(),
        pq_kp.public_key().ml_kem_768.as_bytes(),
        &dpk_pq,
    )
    .unwrap();
    let sas_pq = compute_device_pairing_sas(
        "usr_alice",
        "dev_pq",
        RosterKemAlgorithm::X25519MlKem768,
        pq_kp.public_key().x25519.as_bytes(),
        pq_kp.public_key().ml_kem_768.as_bytes(),
        &dpk_pq,
    )
    .unwrap();
    let trunc_pq: [u8; 20] = digest_pq[..20].try_into().unwrap();
    assert_eq!(sas_pq, format_sas_8x4(&trunc_pq));
    assert!(verify_device_pairing_sas(&sas_pq, &digest_pq));

    // Independent domain check for classical device.
    let cl_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk_cl = gen_ed25519();
    let dpk_cl = dsk_cl.verifying_key().unwrap();
    let digest_cl = compute_device_pairing_digest(
        "usr_alice",
        "dev_cl",
        RosterKemAlgorithm::X25519,
        cl_kp.public_key().as_bytes(),
        &[],
        &dpk_cl,
    )
    .unwrap();
    let mut manual = Sha256::new();
    manual.update(DEVICE_PAIRING_SAS_DOMAIN);
    manual.update(("usr_alice".len() as u64).to_be_bytes());
    manual.update(b"usr_alice");
    manual.update(("dev_cl".len() as u64).to_be_bytes());
    manual.update(b"dev_cl");
    manual.update([RosterKemAlgorithm::X25519.wire_id()]);
    manual.update(cl_kp.public_key().as_bytes());
    manual.update(0u64.to_be_bytes());
    manual.update(dpk_cl.as_bytes());
    let expected_cl: [u8; 32] = manual.finalize().into();
    assert_eq!(digest_cl, expected_cl);
    assert!(verify_device_pairing_digest(&digest_cl, &expected_cl));
}

#[test]
fn t1_f4_recovery_key_hkdf_deterministic_ed25519_key_derivation() {
    let raw_rk = [0x77; 32];
    let rk = SecretBuffer::with_policy(raw_rk, MemoryLockPolicy::NoLock).unwrap();
    let seed1 = derive_recovery_root_seed(
        &rk,
        SigningAlgorithm::Ed25519,
        "usr_alice",
        MemoryLockPolicy::NoLock,
    )
    .unwrap();
    let seed2 = derive_recovery_root_seed(
        &rk,
        SigningAlgorithm::Ed25519,
        "usr_alice",
        MemoryLockPolicy::NoLock,
    )
    .unwrap();
    let mut info = Vec::new();
    info.push(SigningAlgorithm::Ed25519.wire_id());
    info.extend_from_slice(&("usr_alice".len() as u64).to_be_bytes());
    info.extend_from_slice(b"usr_alice");
    let hk = Hkdf::<Sha256>::new(Some(RECOVERY_ROOT_SEED_HKDF_SALT), &raw_rk);
    let mut expected_seed = [0u8; 32];
    hk.expand(&info, &mut expected_seed).unwrap();

    seed1
        .with_lock(|b| {
            assert_eq!(b, &expected_seed);
            Ok(())
        })
        .unwrap();
    seed2
        .with_lock(|b| {
            assert_eq!(b, &expected_seed);
            Ok(())
        })
        .unwrap();

    let key1 = derive_recovery_ed25519_key(&rk, "usr_alice", MemoryLockPolicy::NoLock).unwrap();
    let key2 = derive_recovery_ed25519_key(&rk, "usr_alice", MemoryLockPolicy::NoLock).unwrap();
    assert_eq!(
        key1.verifying_key().unwrap().as_bytes(),
        key2.verifying_key().unwrap().as_bytes()
    );
}

#[test]
fn t1_f4_recovery_key_bech32m_roundtrip_case_insensitive_into_secret_buffer() {
    let rk = generate_recovery_key(MemoryLockPolicy::NoLock).unwrap();
    let encoded = encode_recovery_key_bech32m(&rk).unwrap();
    assert!(encoded.starts_with(&format!("{RECOVERY_KEY_BECH32M_HRP}1")));

    let dec_lower = decode_recovery_key_bech32m(&encoded, MemoryLockPolicy::NoLock).unwrap();
    let dec_upper =
        decode_recovery_key_bech32m(&encoded.to_uppercase(), MemoryLockPolicy::NoLock).unwrap();

    let orig_bytes = rk.with_lock(|b| Ok(b.to_vec())).unwrap();
    assert_eq!(orig_bytes.len(), 32);
    assert_eq!(dec_lower.with_lock(|b| Ok(b.to_vec())).unwrap(), orig_bytes);
    assert_eq!(dec_upper.with_lock(|b| Ok(b.to_vec())).unwrap(), orig_bytes);
}

#[test]
fn t1_f4_sas_and_recovery_domain_isolation_across_users_and_algs() {
    let rsk = gen_ed25519();
    let rpk = rsk.verifying_key().unwrap();
    let sas_a =
        compute_identity_sas("usr_alice", SigningAlgorithm::Ed25519, rpk.as_bytes()).unwrap();
    let sas_b = compute_identity_sas("usr_bob", SigningAlgorithm::Ed25519, rpk.as_bytes()).unwrap();
    assert_ne!(sas_a, sas_b);

    let rk = generate_recovery_key(MemoryLockPolicy::NoLock).unwrap();
    let k_a = derive_recovery_ed25519_key(&rk, "usr_alice", MemoryLockPolicy::NoLock).unwrap();
    let k_b = derive_recovery_ed25519_key(&rk, "usr_bob", MemoryLockPolicy::NoLock).unwrap();
    assert_ne!(
        k_a.verifying_key().unwrap().as_bytes(),
        k_b.verifying_key().unwrap().as_bytes()
    );

    // Confirm algorithm byte `1u8` is domain-bound in HKDF info (different byte yields different seed).
    let raw_rk = rk.with_lock(|b| Ok(b.to_vec())).unwrap();
    let hk = Hkdf::<Sha256>::new(Some(RECOVERY_ROOT_SEED_HKDF_SALT), &raw_rk);
    let mut info_alg1 = vec![1u8];
    info_alg1.extend_from_slice(&("usr_alice".len() as u64).to_be_bytes());
    info_alg1.extend_from_slice(b"usr_alice");
    let mut info_alg2 = vec![2u8];
    info_alg2.extend_from_slice(&("usr_alice".len() as u64).to_be_bytes());
    info_alg2.extend_from_slice(b"usr_alice");
    let mut out1 = [0u8; 32];
    let mut out2 = [0u8; 32];
    hk.expand(&info_alg1, &mut out1).unwrap();
    hk.expand(&info_alg2, &mut out2).unwrap();
    assert_ne!(out1, out2);
}

// ===========================================================================
// TIER 1 — F5: EnvelopeScope::IdentityRoot = 3 & Ephemeral RSK Hygiene (5 Tests)
// ===========================================================================

#[test]
fn t1_f5_envelope_scope_identity_root_id_3_roundtrip() {
    assert_eq!(EnvelopeScope::Workspace.id(), 1);
    assert_eq!(EnvelopeScope::File.id(), 2);
    assert_eq!(EnvelopeScope::IdentityRoot.id(), 3);
    assert_eq!(EnvelopeScope::IdentityRoot.as_str(), "identity_root");
    assert_eq!(EnvelopeScope::from_id(3), Some(EnvelopeScope::IdentityRoot));
    assert_ne!(EnvelopeScope::IdentityRoot, EnvelopeScope::Workspace);
    assert_ne!(EnvelopeScope::IdentityRoot, EnvelopeScope::File);
}

#[test]
fn t1_f5_wrap_and_unwrap_rsk_seed_under_identity_root_scope() {
    let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let expected_rpk = rsk.verifying_key().unwrap();
    let dev_b_kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let aad = b"usr_alice:identity_root_transfer:v1";

    let mut opts = WrapOptions::new_hybrid(aad).with_lock_policy(MemoryLockPolicy::NoLock);
    opts.scope = EnvelopeScope::IdentityRoot;
    let env = wrap_key_hybrid_with_options(rsk.seed_buffer(), dev_b_kp.public_key(), opts).unwrap();
    assert_eq!(env.scope, EnvelopeScope::IdentityRoot);

    let unwrapped_seed = unwrap_key_hybrid(&env, &dev_b_kp, aad).unwrap();
    let recovered_rsk = Ed25519SigningKey::from_secret_buffer(unwrapped_seed).unwrap();
    assert_eq!(
        recovered_rsk.verifying_key().unwrap().as_bytes(),
        expected_rpk.as_bytes()
    );

    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_alice".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_010,
            entries: vec![dev_a],
        },
        &recovered_rsk,
    )
    .unwrap();
    assert!(verify_device_roster_statement(&stmt).is_ok());
}

#[test]
fn t1_f5_secret_buffer_with_lock_scoped_access_returns_computed_value() {
    let canary = [0x42u8; 32];
    let buf = SecretBuffer::with_policy(canary, MemoryLockPolicy::BestEffort).unwrap();
    let digest = buf.with_lock(|bytes| Ok(sha256_digest(bytes))).unwrap();
    assert_eq!(digest, sha256_digest(&canary));
    // Buffer remains intact and usable until explicit purge/drop.
    let len = buf.with_lock(|bytes| Ok(bytes.len())).unwrap();
    assert_eq!(len, 32);
}

#[test]
fn t1_f5_ephemeral_rsk_purge_registry_zeroizes_and_fails_closed() {
    let registry = PurgeRegistry::new();
    let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let handle = registry.register_secret(rsk);

    let sig = handle
        .with_lock(|k| k.sign(b"pre-purge-transcript"))
        .expect("pre-purge sign");
    let vk = handle
        .with_lock(|k| k.verifying_key())
        .expect("pre-purge vk");
    vk.verify_strict(b"pre-purge-transcript", &sig).unwrap();

    registry.on_file_close();

    assert!(matches!(
        handle.with_lock(|k| k.sign(b"post-purge")),
        Err(CryptoError::SecretPurged)
    ));
    assert!(matches!(
        handle.with_lock(|k| k.verifying_key()),
        Err(CryptoError::SecretPurged)
    ));
}

#[test]
fn t1_f5_rsk_and_recovery_secret_debug_output_redacted() {
    let canary_seed = [
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x13, 0x37, 0x42, 0x99, 0xaa, 0xbb, 0xcc,
        0xdd, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6,
        0xf7, 0x08,
    ];
    let seed_buf = SecretBuffer::with_policy(canary_seed, MemoryLockPolicy::BestEffort).unwrap();
    let buf_dbg = format!("{seed_buf:?}");
    assert!(buf_dbg.contains("REDACTED"), "buf_dbg={buf_dbg}");
    assert!(!buf_dbg.contains("deadbeef"));
    assert!(!buf_dbg.contains("222, 173"));

    let rsk = Ed25519SigningKey::from_secret_buffer(seed_buf).unwrap();
    let rsk_dbg = format!("{rsk:?}");
    assert!(rsk_dbg.contains("REDACTED"), "rsk_dbg={rsk_dbg}");
    assert!(!rsk_dbg.contains("deadbeef"));
    assert!(!rsk_dbg.contains("222, 173"));
}

// ===========================================================================
// TIER 2 — F1: DeviceRosterStatement Adversarial & Boundary Checks (5 Tests)
// ===========================================================================

#[test]
fn t2_f1_roster_rejects_unsorted_and_duplicate_device_ids() {
    let rsk = gen_ed25519();
    let (dev_a, _, _) =
        make_classical_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let (dev_b, _, _) =
        make_classical_roster_entry("dev_b", RosterDeviceStatus::Active, 1_770_000_002, None);

    // Unsorted: ["dev_b", "dev_a"].
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_u".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![dev_b.clone(), dev_a.clone()],
            },
            &rsk,
        )
        .is_err()
    );

    // Duplicate: ["dev_a", "dev_a"].
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_u".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![dev_a.clone(), dev_a.clone()],
            },
            &rsk,
        )
        .is_err()
    );

    // Direct struct verification rejects unsorted too.
    let valid = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_u".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_010,
            entries: vec![dev_a, dev_b],
        },
        &rsk,
    )
    .unwrap();
    let mut swapped = valid;
    swapped.entries.swap(0, 1);
    assert!(encode_device_roster_transcript(&swapped).is_err());
    assert!(verify_device_roster_statement(&swapped).is_err());
}

#[test]
fn t2_f1_roster_rejects_dropped_device_or_revoked_resurrection_or_tombstone_mutation() {
    let rsk = gen_ed25519();
    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let (dev_b, _, _) = make_pq_roster_entry(
        "dev_b",
        RosterDeviceStatus::Revoked,
        1_770_000_002,
        Some(1_770_000_050),
    );
    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_tomb".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_055,
            entries: vec![dev_a.clone(), dev_b.clone()],
        },
        &rsk,
    )
    .unwrap();
    let h1 = hash_device_roster_statement(&s1).unwrap();

    // 1) Dropped device (omitting dev_b).
    let s_drop = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_tomb".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_060,
            entries: vec![dev_a.clone()],
        },
        &rsk,
    )
    .unwrap();
    assert!(verify_device_roster_transition(Some(&s1), &s_drop).is_err());

    // 2) Revoked -> Active resurrection.
    let mut dev_b_res = dev_b.clone();
    dev_b_res.status = RosterDeviceStatus::Active;
    dev_b_res.revoked_at = None;
    let s_res = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_tomb".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_060,
            entries: vec![dev_a.clone(), dev_b_res],
        },
        &rsk,
    )
    .unwrap();
    assert!(verify_device_roster_transition(Some(&s1), &s_res).is_err());

    // 3) Mutated revoked_at on tombstone.
    let mut dev_b_mut_rev = dev_b.clone();
    dev_b_mut_rev.revoked_at = Some(1_770_000_051);
    let s_mut_rev = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_tomb".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_060,
            entries: vec![dev_a.clone(), dev_b_mut_rev],
        },
        &rsk,
    )
    .unwrap();
    assert!(verify_device_roster_transition(Some(&s1), &s_mut_rev).is_err());

    // 4) Mutated enrolled_at / public_key_x25519 / device_signing_pk on tombstone.
    let mut dev_b_mut_pk = dev_b.clone();
    dev_b_mut_pk.public_key_x25519[0] ^= 0xff;
    let s_mut_pk = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_tomb".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_060,
            entries: vec![dev_a.clone(), dev_b_mut_pk],
        },
        &rsk,
    )
    .unwrap();
    assert!(verify_device_roster_transition(Some(&s1), &s_mut_pk).is_err());

    let mut dev_b_mut_enr = dev_b;
    dev_b_mut_enr.enrolled_at += 1;
    let s_mut_enr = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_tomb".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_060,
            entries: vec![dev_a, dev_b_mut_enr],
        },
        &rsk,
    )
    .unwrap();
    assert!(verify_device_roster_transition(Some(&s1), &s_mut_enr).is_err());
}

#[test]
fn t2_f1_roster_rejects_pq_downgrade_and_intra_gen_root_pk_change() {
    let rsk1 = gen_ed25519();
    let rsk2 = gen_ed25519();
    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_pq".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_010,
            entries: vec![dev_a.clone()],
        },
        &rsk1,
    )
    .unwrap();
    let h1 = hash_device_roster_statement(&s1).unwrap();

    // Downgrade dev_a from X25519MlKem768 -> X25519.
    let mut dev_a_down = dev_a.clone();
    dev_a_down.kem_algorithm = RosterKemAlgorithm::X25519;
    dev_a_down.public_key_mlkem.clear();
    let s_down = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_pq".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_020,
            entries: vec![dev_a_down],
        },
        &rsk1,
    )
    .unwrap();
    assert!(verify_device_roster_transition(Some(&s1), &s_down).is_err());

    // Intra-generation root_pk change (rsk2 signing gen=1 seq=2).
    let s_swap_root = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_pq".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_020,
            entries: vec![dev_a],
        },
        &rsk2,
    )
    .unwrap();
    assert!(verify_device_roster_transition(Some(&s1), &s_swap_root).is_err());
}

#[test]
fn t2_f1_roster_rejects_invalid_seq_gen_prev_hash_and_revoked_at_mismatch() {
    let rsk = gen_ed25519();
    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);

    // root_generation = 0.
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_inv".to_owned(),
                root_generation: 0,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![dev_a.clone()],
            },
            &rsk,
        )
        .is_err()
    );

    // roster_seq = 0.
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_inv".to_owned(),
                root_generation: 1,
                roster_seq: 0,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![dev_a.clone()],
            },
            &rsk,
        )
        .is_err()
    );

    // seq=1 with non-zero prev_hash.
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_inv".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0x01; 32],
                issued_at: 1_770_000_010,
                entries: vec![dev_a.clone()],
            },
            &rsk,
        )
        .is_err()
    );

    // seq=2 with all-zero prev_hash.
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_inv".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![dev_a.clone()],
            },
            &rsk,
        )
        .is_err()
    );

    // Active with revoked_at = Some(_).
    let mut bad_active = dev_a.clone();
    bad_active.revoked_at = Some(1_770_000_005);
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_inv".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![bad_active],
            },
            &rsk,
        )
        .is_err()
    );

    // Revoked with revoked_at = None.
    let mut bad_rev = dev_a.clone();
    bad_rev.status = RosterDeviceStatus::Revoked;
    bad_rev.revoked_at = None;
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_inv".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![bad_rev],
            },
            &rsk,
        )
        .is_err()
    );

    // X25519 with non-empty mlkem; X25519MlKem768 with truncated mlkem.
    let mut bad_cl = make_classical_roster_entry("dev_cl", RosterDeviceStatus::Active, 1, None).0;
    bad_cl.public_key_mlkem = vec![0xaa; 16];
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_inv".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![bad_cl],
            },
            &rsk,
        )
        .is_err()
    );

    let mut bad_pq = dev_a;
    bad_pq.public_key_mlkem.truncate(1183);
    assert!(
        sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_inv".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_010,
                entries: vec![bad_pq],
            },
            &rsk,
        )
        .is_err()
    );
}

#[test]
fn t2_f1_roster_rejects_phase2_sig_alg_and_non_canonical_ed25519_key_or_sig() {
    assert!(SigningAlgorithm::from_wire_id(99).is_err());
    assert!(
        SigningAlgorithm::Ed25519MlDsa65
            .ensure_phase1_supported()
            .is_err()
    );

    let rsk = gen_ed25519();
    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let valid = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_nc".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_010,
            entries: vec![dev_a],
        },
        &rsk,
    )
    .unwrap();

    // Phase-2 reserved sig_alg=2 fails closed.
    let mut phase2 = valid.clone();
    phase2.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    phase2.pq_signature = Some(vec![0xab; 3_309]);
    assert!(verify_device_roster_statement(&phase2).is_err());

    // Small-order & non-canonical Ed25519 root_pk rejected.
    for bad_pk in BAD_ED25519_PUBLIC_KEYS {
        assert!(Ed25519VerifyingKey::try_from_bytes(bad_pk).is_err());
        let mut bad_stmt = valid.clone();
        bad_stmt.root_pk = bad_pk.to_vec();
        assert!(verify_device_roster_statement(&bad_stmt).is_err());
    }

    // Malleable signature S' = S + L rejected by verify_strict.
    let mut mall = valid.clone();
    mall.signature = make_malleable_signature(&valid.signature);
    assert!(verify_device_roster_statement(&mall).is_err());

    // 1-bit flip in signature rejected.
    let mut flipped = valid;
    let mut sig_bytes = *flipped.signature.as_bytes();
    sig_bytes[0] ^= 0x01;
    flipped.signature = Ed25519Signature::from_bytes(sig_bytes);
    assert!(verify_device_roster_statement(&flipped).is_err());
}

// ===========================================================================
// TIER 2 — F2: WorkspaceAuthorityStatement Adversarial Checks (5 Tests)
// ===========================================================================

#[test]
fn t2_f2_authority_rejects_zero_owners_and_last_owner_removal() {
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let pk_a = rsk_a.verifying_key().unwrap().as_bytes().to_vec();
    let pk_b = rsk_b.verifying_key().unwrap().as_bytes().to_vec();

    // Genesis with only Admin -> LastWorkspaceOwner.
    let res = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_no_own".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_bob".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_bob".to_owned(),
                role: WorkspaceAuthorityRole::Admin,
                member_root_pk: pk_b.clone(),
            }],
        },
        &rsk_b,
    );
    assert!(matches!(res, Err(CryptoError::LastWorkspaceOwner)));

    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_no_own".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_b.clone(),
                },
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = hash_workspace_authority_statement(&a1).unwrap();

    // Manually build a seq=2 statement where sole Owner demotes self to Admin.
    let mut demote_self = WorkspaceAuthorityStatement {
        format_version: 1,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: "ws_no_own".to_owned(),
        authority_seq: 2,
        genesis_wk_version: 1,
        prev_hash: h1,
        signer_user_id: "usr_alice".to_owned(),
        signer_root_pk: pk_a,
        issued_at: 1_770_000_002,
        members: vec![
            WorkspaceAuthorityMember {
                user_id: "usr_alice".to_owned(),
                role: WorkspaceAuthorityRole::Admin,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            },
            WorkspaceAuthorityMember {
                user_id: "usr_bob".to_owned(),
                role: WorkspaceAuthorityRole::Admin,
                member_root_pk: pk_b,
            },
        ],
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    };
    let t = encode_workspace_authority_transcript(&demote_self).unwrap();
    demote_self.signature = rsk_a.sign(&t).unwrap();
    assert!(matches!(
        verify_workspace_authority_transition(Some(&a1), &demote_self),
        Err(CryptoError::LastWorkspaceOwner)
    ));
}

#[test]
fn t2_f2_authority_rejects_admin_granting_modifying_or_removing_owner() {
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();
    let rsk_a_alt = gen_ed25519();
    let pk_a = rsk_a.verifying_key().unwrap().as_bytes().to_vec();
    let pk_b = rsk_b.verifying_key().unwrap().as_bytes().to_vec();
    let pk_c = rsk_c.verifying_key().unwrap().as_bytes().to_vec();

    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_esc".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_a.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_b.clone(),
                },
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = hash_workspace_authority_statement(&a1).unwrap();

    let sign_raw_as_bob = |members: Vec<WorkspaceAuthorityMember>| -> WorkspaceAuthorityStatement {
        let mut stmt = WorkspaceAuthorityStatement {
            format_version: 1,
            signature_algorithm: SigningAlgorithm::Ed25519,
            workspace_id: "ws_esc".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: "usr_bob".to_owned(),
            signer_root_pk: pk_b.clone(),
            issued_at: 1_770_000_002,
            members,
            signature: Ed25519Signature::from_bytes([0u8; 64]),
            pq_signature: None,
        };
        let t = encode_workspace_authority_transcript(&stmt).unwrap();
        stmt.signature = rsk_b.sign(&t).unwrap();
        stmt
    };

    // (a) Promote self to Owner.
    let s_self = sign_raw_as_bob(vec![
        WorkspaceAuthorityMember {
            user_id: "usr_alice".to_owned(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: pk_a.clone(),
        },
        WorkspaceAuthorityMember {
            user_id: "usr_bob".to_owned(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: pk_b.clone(),
        },
    ]);
    assert!(matches!(
        verify_workspace_authority_transition(Some(&a1), &s_self),
        Err(CryptoError::AuthorityPermissionDenied(_))
    ));

    // (b) Add new Owner Carol.
    let s_add_own = sign_raw_as_bob(vec![
        WorkspaceAuthorityMember {
            user_id: "usr_alice".to_owned(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: pk_a.clone(),
        },
        WorkspaceAuthorityMember {
            user_id: "usr_bob".to_owned(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: pk_b.clone(),
        },
        WorkspaceAuthorityMember {
            user_id: "usr_carol".to_owned(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: pk_c,
        },
    ]);
    assert!(matches!(
        verify_workspace_authority_transition(Some(&a1), &s_add_own),
        Err(CryptoError::AuthorityPermissionDenied(_))
    ));

    // (c) Demote Alice to Admin.
    let s_demote = sign_raw_as_bob(vec![
        WorkspaceAuthorityMember {
            user_id: "usr_alice".to_owned(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: pk_a.clone(),
        },
        WorkspaceAuthorityMember {
            user_id: "usr_bob".to_owned(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: pk_b.clone(),
        },
    ]);
    assert!(matches!(
        verify_workspace_authority_transition(Some(&a1), &s_demote),
        Err(CryptoError::AuthorityPermissionDenied(_))
    ));

    // (d) Remove Alice (Owner).
    let s_remove = sign_raw_as_bob(vec![WorkspaceAuthorityMember {
        user_id: "usr_bob".to_owned(),
        role: WorkspaceAuthorityRole::Admin,
        member_root_pk: pk_b.clone(),
    }]);
    assert!(matches!(
        verify_workspace_authority_transition(Some(&a1), &s_remove),
        Err(CryptoError::AuthorityPermissionDenied(_))
    ));

    // (e) Mutate Owner's member_root_pk.
    let s_mut_pk = sign_raw_as_bob(vec![
        WorkspaceAuthorityMember {
            user_id: "usr_alice".to_owned(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: rsk_a_alt.verifying_key().unwrap().as_bytes().to_vec(),
        },
        WorkspaceAuthorityMember {
            user_id: "usr_bob".to_owned(),
            role: WorkspaceAuthorityRole::Admin,
            member_root_pk: pk_b.clone(),
        },
    ]);
    assert!(matches!(
        verify_workspace_authority_transition(Some(&a1), &s_mut_pk),
        Err(CryptoError::AuthorityPermissionDenied(_))
    ));
}

#[test]
fn t2_f2_authority_rejects_viewer_or_editor_or_outsider_signer() {
    let rsk_a = gen_ed25519();
    let rsk_e = gen_ed25519();
    let rsk_v = gen_ed25519();
    let rsk_out = gen_ed25519();
    let pk_a = rsk_a.verifying_key().unwrap().as_bytes().to_vec();
    let pk_e = rsk_e.verifying_key().unwrap().as_bytes().to_vec();
    let pk_v = rsk_v.verifying_key().unwrap().as_bytes().to_vec();

    let members = vec![
        WorkspaceAuthorityMember {
            user_id: "usr_alice".to_owned(),
            role: WorkspaceAuthorityRole::Owner,
            member_root_pk: pk_a,
        },
        WorkspaceAuthorityMember {
            user_id: "usr_ed".to_owned(),
            role: WorkspaceAuthorityRole::Editor,
            member_root_pk: pk_e,
        },
        WorkspaceAuthorityMember {
            user_id: "usr_vi".to_owned(),
            role: WorkspaceAuthorityRole::Viewer,
            member_root_pk: pk_v,
        },
    ];
    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_perm".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: members.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = hash_workspace_authority_statement(&a1).unwrap();

    for (uid, key) in [
        ("usr_ed", &rsk_e),
        ("usr_vi", &rsk_v),
        ("usr_outsider", &rsk_out),
    ] {
        let s2 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_perm".to_owned(),
                authority_seq: 2,
                genesis_wk_version: 1,
                prev_hash: h1,
                signer_user_id: uid.to_owned(),
                issued_at: 1_770_000_002,
                members: members.clone(),
            },
            key,
        )
        .unwrap();
        assert!(verify_workspace_authority_transition(Some(&a1), &s2).is_err());
    }

    // Genesis signed by Editor instead of Owner rejected.
    let bad_gen = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_perm".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_ed".to_owned(),
            issued_at: 1_770_000_001,
            members,
        },
        &rsk_e,
    );
    assert!(bad_gen.is_err());
}

#[test]
fn t2_f2_authority_rejects_genesis_wk_version_mutation_and_broken_chain() {
    let rsk_a = gen_ed25519();
    let rsk_other = gen_ed25519();
    let pk_a = rsk_a.verifying_key().unwrap().as_bytes().to_vec();
    let member_a = vec![WorkspaceAuthorityMember {
        user_id: "usr_alice".to_owned(),
        role: WorkspaceAuthorityRole::Owner,
        member_root_pk: pk_a,
    }];

    // genesis_wk_version = 0 rejected.
    assert!(
        sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_bc".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 0,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_alice".to_owned(),
                issued_at: 1_770_000_001,
                members: member_a.clone(),
            },
            &rsk_a,
        )
        .is_err()
    );

    // seq=1 non-zero prev_hash rejected.
    assert!(
        sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_bc".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0x11; 32],
                signer_user_id: "usr_alice".to_owned(),
                issued_at: 1_770_000_001,
                members: member_a.clone(),
            },
            &rsk_a,
        )
        .is_err()
    );

    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_bc".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: member_a.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    let h1 = hash_workspace_authority_statement(&a1).unwrap();

    // Mutated genesis_wk_version 1 -> 2 rejected.
    let mut_g = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_bc".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 2,
            prev_hash: h1,
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_002,
            members: member_a.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    assert!(verify_workspace_authority_transition(Some(&a1), &mut_g).is_err());

    // Wrong prev_hash rejected.
    let wrong_prev = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_bc".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: [0x99; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_002,
            members: member_a.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    assert!(verify_workspace_authority_transition(Some(&a1), &wrong_prev).is_err());

    // Sequence gap seq=3 rejected.
    let gap = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_bc".to_owned(),
            authority_seq: 3,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_002,
            members: member_a.clone(),
        },
        &rsk_a,
    )
    .unwrap();
    assert!(verify_workspace_authority_transition(Some(&a1), &gap).is_err());

    // signer_root_pk mismatch vs prev.members[signer] rejected.
    let wrong_signer_pk = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_bc".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: h1,
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_002,
            members: member_a,
        },
        &rsk_other,
    )
    .unwrap();
    assert!(verify_workspace_authority_transition(Some(&a1), &wrong_signer_pk).is_err());
}

#[test]
fn t2_f2_authority_rejects_unsorted_duplicate_members_and_bad_sig() {
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let m_a = WorkspaceAuthorityMember {
        user_id: "usr_alice".to_owned(),
        role: WorkspaceAuthorityRole::Owner,
        member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
    };
    let m_b = WorkspaceAuthorityMember {
        user_id: "usr_bob".to_owned(),
        role: WorkspaceAuthorityRole::Editor,
        member_root_pk: rsk_b.verifying_key().unwrap().as_bytes().to_vec(),
    };

    // Unsorted members.
    assert!(
        sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_ud".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_alice".to_owned(),
                issued_at: 1_770_000_001,
                members: vec![m_b.clone(), m_a.clone()],
            },
            &rsk_a,
        )
        .is_err()
    );

    // Duplicate user_id.
    assert!(
        sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_ud".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_alice".to_owned(),
                issued_at: 1_770_000_001,
                members: vec![m_a.clone(), m_a.clone()],
            },
            &rsk_a,
        )
        .is_err()
    );

    let valid = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_ud".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![m_a, m_b],
        },
        &rsk_a,
    )
    .unwrap();

    // Tampered member role after signing fails verify.
    let mut tampered = valid.clone();
    tampered.members[1].role = WorkspaceAuthorityRole::Owner;
    assert!(verify_workspace_authority_statement(&tampered).is_err());

    // Phase-2 sig_alg=2 fails closed.
    let mut phase2 = valid;
    phase2.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    phase2.pq_signature = Some(vec![0x11; 3_309]);
    assert!(verify_workspace_authority_statement(&phase2).is_err());
}

// ===========================================================================
// TIER 2 — F3: WkekEpochCommitment Adversarial & Boundary Checks (5 Tests)
// ===========================================================================

#[test]
fn t2_f3_commitment_rejects_wrong_wkek_or_mutated_hkdf_context() {
    let wkek = gen_secret_32();
    let wrong_wkek = gen_secret_32();
    let prev_hash = [0x11; 32];
    let auth_hash = [0x22; 32];
    let rec_hash = [0x33; 32];

    let expected = compute_wkek_key_commitment(
        &wkek,
        "ws_ctx",
        2,
        &prev_hash,
        3,
        &auth_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();

    // Wrong WKEK.
    assert!(
        verify_wkek_key_commitment(
            &wrong_wkek,
            "ws_ctx",
            2,
            &prev_hash,
            3,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
            &expected,
        )
        .is_err()
    );
    // Mutated workspace_id.
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_cty",
            2,
            &prev_hash,
            3,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
            &expected,
        )
        .is_err()
    );
    // Mutated wk_version.
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_ctx",
            3,
            &prev_hash,
            3,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
            &expected,
        )
        .is_err()
    );
    // Mutated prev_commitment_hash.
    let mut bad_prev = prev_hash;
    bad_prev[0] ^= 0x01;
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_ctx",
            2,
            &bad_prev,
            3,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
            &expected,
        )
        .is_err()
    );
    // Mutated authority_seq.
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_ctx",
            2,
            &prev_hash,
            4,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
            &expected,
        )
        .is_err()
    );
    // Mutated authority_statement_hash.
    let mut bad_auth = auth_hash;
    bad_auth[31] ^= 0x80;
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_ctx",
            2,
            &prev_hash,
            3,
            &bad_auth,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
            &expected,
        )
        .is_err()
    );
    // Mutated wrap_posture.
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_ctx",
            2,
            &prev_hash,
            3,
            &auth_hash,
            WkekWrapPosture::MixedClassical,
            CipherSuite::Aes256Gcm,
            &rec_hash,
            &expected,
        )
        .is_err()
    );
    // Mutated payload_cipher_suite.
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_ctx",
            2,
            &prev_hash,
            3,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::ChaCha20Poly1305,
            &rec_hash,
            &expected,
        )
        .is_err()
    );
    // Mutated recipient_devices_hash.
    let mut bad_rec = rec_hash;
    bad_rec[15] ^= 0x04;
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_ctx",
            2,
            &prev_hash,
            3,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &bad_rec,
            &expected,
        )
        .is_err()
    );
}

#[test]
fn t2_f3_recipient_devices_hash_rejects_unsorted_or_duplicate_pairs() {
    let (a1, _) = make_pq_recipient("usr_alice", "dev_1");
    let (a2, _) = make_pq_recipient("usr_alice", "dev_2");
    let (b1, _) = make_pq_recipient("usr_bob", "dev_1");

    // Unsorted by user_id.
    assert!(compute_recipient_devices_hash(&[b1, a1.clone()]).is_err());
    // Unsorted by device_id within same user_id.
    assert!(compute_recipient_devices_hash(&[a2, a1.clone()]).is_err());
    // Duplicate (user_id, device_id).
    assert!(compute_recipient_devices_hash(&[a1.clone(), a1]).is_err());
}

#[test]
fn t2_f3_commitment_rejects_invalid_signer_device_id_and_roster_seq_pairing() {
    let dsk = gen_ed25519();
    let base = UnsignedWkekEpochCommitment {
        workspace_id: "ws_pair".to_owned(),
        wk_version: 1,
        prev_commitment_hash: [0u8; 32],
        authority_seq: 1,
        authority_statement_hash: [0x11; 32],
        wrap_posture: WkekWrapPosture::StrictPqHybrid,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        recipient_devices_hash: [0x22; 32],
        wkek_key_commitment: [0x33; 32],
        issued_at: 1_770_000_010,
        signer_user_id: "usr_alice".to_owned(),
        signer_root_generation: 1,
        signer_roster_seq: 0,
        signer_device_id: Some("dev_a".to_owned()),
    };
    // (0, Some("dev_a")) rejected.
    assert!(sign_wkek_epoch_commitment(base.clone(), &dsk).is_err());

    // (1, None) rejected.
    let mut c2 = base.clone();
    c2.signer_roster_seq = 1;
    c2.signer_device_id = None;
    assert!(sign_wkek_epoch_commitment(c2, &dsk).is_err());

    // (1, Some("")) rejected.
    let mut c3 = base.clone();
    c3.signer_roster_seq = 1;
    c3.signer_device_id = Some(String::new());
    assert!(sign_wkek_epoch_commitment(c3, &dsk).is_err());

    // signer_root_generation = 0 rejected.
    let mut c4 = base;
    c4.signer_root_generation = 0;
    c4.signer_device_id = None;
    assert!(sign_wkek_epoch_commitment(c4, &dsk).is_err());
}

#[test]
fn t2_f3_commitment_rejects_zero_wk_version_or_zero_authority_seq() {
    let dsk = gen_ed25519();
    let valid = UnsignedWkekEpochCommitment {
        workspace_id: "ws_zero".to_owned(),
        wk_version: 1,
        prev_commitment_hash: [0u8; 32],
        authority_seq: 1,
        authority_statement_hash: [0x11; 32],
        wrap_posture: WkekWrapPosture::StrictPqHybrid,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        recipient_devices_hash: [0x22; 32],
        wkek_key_commitment: [0x33; 32],
        issued_at: 1_770_000_010,
        signer_user_id: "usr_alice".to_owned(),
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: Some("dev_a".to_owned()),
    };

    let mut z_wk = valid.clone();
    z_wk.wk_version = 0;
    assert!(sign_wkek_epoch_commitment(z_wk, &dsk).is_err());

    let mut z_auth = valid.clone();
    z_auth.authority_seq = 0;
    assert!(sign_wkek_epoch_commitment(z_auth, &dsk).is_err());

    // Transition check: genesis_wk_version = 4 rejects wk_version = 1 with prev=[0;32].
    let c1 = sign_wkek_epoch_commitment(valid.clone(), &dsk).unwrap();
    assert!(
        verify_wkek_epoch_commitment_transition(4, None, &c1, &dsk.verifying_key().unwrap())
            .is_err()
    );

    // Transition check: v2 with prev=[0;32] rejected.
    let mut v2_zero_prev = valid;
    v2_zero_prev.wk_version = 2;
    let c2_bad = sign_wkek_epoch_commitment(v2_zero_prev, &dsk).unwrap();
    assert!(
        verify_wkek_epoch_commitment_transition(
            1,
            Some(&c1),
            &c2_bad,
            &dsk.verifying_key().unwrap()
        )
        .is_err()
    );
}

#[test]
fn t2_f3_commitment_rejects_tampered_transcript_and_wrong_signer_key() {
    let dsk = gen_ed25519();
    let other_dsk = gen_ed25519();
    let comm = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_tamp".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: [0x11; 32],
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: [0x22; 32],
            wkek_key_commitment: [0x33; 32],
            issued_at: 1_770_000_010,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_a".to_owned()),
        },
        &dsk,
    )
    .unwrap();

    // Wrong verifying key.
    assert!(verify_wkek_epoch_commitment(&comm, &other_dsk.verifying_key().unwrap()).is_err());

    // Tampered wrap_posture.
    let mut tamp_posture = comm.clone();
    tamp_posture.wrap_posture = WkekWrapPosture::MixedClassical;
    assert!(verify_wkek_epoch_commitment(&tamp_posture, &dsk.verifying_key().unwrap()).is_err());

    // Tampered signature byte.
    let mut tamp_sig = comm;
    let mut sb = *tamp_sig.signature.as_bytes();
    sb[63] ^= 0x01;
    tamp_sig.signature = Ed25519Signature::from_bytes(sb);
    assert!(verify_wkek_epoch_commitment(&tamp_sig, &dsk.verifying_key().unwrap()).is_err());
}

// ===========================================================================
// TIER 2 — F4: SAS, Pairing Digest & Recovery Key Adversarial Checks (5 Tests)
// ===========================================================================

#[test]
fn t2_f4_identity_sas_rejects_empty_user_id_wrong_key_len_and_bad_alg() {
    let rsk = gen_ed25519();
    let rpk = rsk.verifying_key().unwrap();
    assert!(compute_identity_sas("", SigningAlgorithm::Ed25519, rpk.as_bytes()).is_err());
    assert!(compute_identity_sas("usr_a", SigningAlgorithm::Ed25519, &[0x11; 31]).is_err());
    assert!(compute_identity_sas("usr_a", SigningAlgorithm::Ed25519, &[0x11; 33]).is_err());
    assert!(matches!(
        compute_identity_sas("usr_a", SigningAlgorithm::Ed25519MlDsa65, rpk.as_bytes()),
        Err(CryptoError::UnsupportedFormat(_))
    ));
}

#[test]
fn t2_f4_pairing_digest_rejects_empty_ids_and_mlkem_length_mismatch() {
    let pq_kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = gen_ed25519();
    let dpk = dsk.verifying_key().unwrap();

    assert!(
        compute_device_pairing_digest(
            "",
            "dev_1",
            RosterKemAlgorithm::X25519MlKem768,
            pq_kp.public_key().x25519.as_bytes(),
            pq_kp.public_key().ml_kem_768.as_bytes(),
            &dpk,
        )
        .is_err()
    );
    assert!(
        compute_device_pairing_digest(
            "usr_a",
            "",
            RosterKemAlgorithm::X25519MlKem768,
            pq_kp.public_key().x25519.as_bytes(),
            pq_kp.public_key().ml_kem_768.as_bytes(),
            &dpk,
        )
        .is_err()
    );
    // X25519 with non-empty mlkem rejected.
    assert!(
        compute_device_pairing_digest(
            "usr_a",
            "dev_1",
            RosterKemAlgorithm::X25519,
            pq_kp.public_key().x25519.as_bytes(),
            &[0xaa; 16],
            &dpk,
        )
        .is_err()
    );
    // X25519MlKem768 with empty or 1183B mlkem rejected.
    assert!(
        compute_device_pairing_digest(
            "usr_a",
            "dev_1",
            RosterKemAlgorithm::X25519MlKem768,
            pq_kp.public_key().x25519.as_bytes(),
            &[],
            &dpk,
        )
        .is_err()
    );
    assert!(
        compute_device_pairing_digest(
            "usr_a",
            "dev_1",
            RosterKemAlgorithm::X25519MlKem768,
            pq_kp.public_key().x25519.as_bytes(),
            &pq_kp.public_key().ml_kem_768.as_bytes()[..1183],
            &dpk,
        )
        .is_err()
    );
}

#[test]
fn t2_f4_recovery_hkdf_rejects_short_or_purged_ikm_and_unsupported_alg() {
    let short_16 = SecretBuffer::with_policy([0x11; 16], MemoryLockPolicy::NoLock).unwrap();
    assert!(matches!(
        derive_recovery_root_seed(
            &short_16,
            SigningAlgorithm::Ed25519,
            "usr_a",
            MemoryLockPolicy::NoLock
        ),
        Err(CryptoError::InvalidKeyLength { .. })
    ));

    let short_31 = SecretBuffer::with_policy([0x11; 31], MemoryLockPolicy::NoLock).unwrap();
    assert!(matches!(
        derive_recovery_root_seed(
            &short_31,
            SigningAlgorithm::Ed25519,
            "usr_a",
            MemoryLockPolicy::NoLock
        ),
        Err(CryptoError::InvalidKeyLength { .. })
    ));

    let mut purged = generate_recovery_key(MemoryLockPolicy::NoLock).unwrap();
    purged.purge();
    assert!(matches!(
        derive_recovery_root_seed(
            &purged,
            SigningAlgorithm::Ed25519,
            "usr_a",
            MemoryLockPolicy::NoLock
        ),
        Err(CryptoError::SecretPurged)
    ));

    let valid = generate_recovery_key(MemoryLockPolicy::NoLock).unwrap();
    assert!(
        derive_recovery_root_seed(
            &valid,
            SigningAlgorithm::Ed25519,
            "",
            MemoryLockPolicy::NoLock
        )
        .is_err()
    );
    assert!(matches!(
        derive_recovery_root_seed(
            &valid,
            SigningAlgorithm::Ed25519MlDsa65,
            "usr_a",
            MemoryLockPolicy::NoLock
        ),
        Err(CryptoError::UnsupportedFormat(_))
    ));
}

#[test]
fn t2_f4_bech32m_rejects_corrupted_checksum_wrong_hrp_mixed_case_and_bad_len() {
    let rk = generate_recovery_key(MemoryLockPolicy::NoLock).unwrap();
    let encoded = encode_recovery_key_bech32m(&rk).unwrap();

    // Flip 1 character in checksum tail.
    let mut bad_csum = encoded.to_string();
    let last = bad_csum.pop().unwrap();
    let replacement = if last == 'q' { 'p' } else { 'q' };
    bad_csum.push(replacement);
    assert!(decode_recovery_key_bech32m(&bad_csum, MemoryLockPolicy::NoLock).is_err());

    // Wrong HRP.
    let wrong_hrp = encoded.replacen("veilrec1", "bc1", 1);
    assert!(decode_recovery_key_bech32m(&wrong_hrp, MemoryLockPolicy::NoLock).is_err());

    // Mixed case.
    let mut mixed = encoded.to_string();
    mixed.replace_range(0..1, "V");
    assert!(decode_recovery_key_bech32m(&mixed, MemoryLockPolicy::NoLock).is_err());

    // Truncated.
    let truncated = &encoded[..encoded.len() - 4];
    assert!(decode_recovery_key_bech32m(truncated, MemoryLockPolicy::NoLock).is_err());
}

#[test]
fn t2_f4_pairing_digest_changes_on_single_bit_mitm_key_substitution() {
    let pq_kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let dsk = gen_ed25519();
    let dpk = dsk.verifying_key().unwrap();
    let x_bytes = *pq_kp.public_key().x25519.as_bytes();
    let ml_bytes = pq_kp.public_key().ml_kem_768.as_bytes().to_vec();

    let base_digest = compute_device_pairing_digest(
        "usr_alice",
        "dev_b",
        RosterKemAlgorithm::X25519MlKem768,
        &x_bytes,
        &ml_bytes,
        &dpk,
    )
    .unwrap();
    let base_sas = compute_device_pairing_sas(
        "usr_alice",
        "dev_b",
        RosterKemAlgorithm::X25519MlKem768,
        &x_bytes,
        &ml_bytes,
        &dpk,
    )
    .unwrap();

    // Flip 1 bit in X25519 PK.
    let mut x_alt = x_bytes;
    x_alt[0] ^= 0x01;
    let d_x = compute_device_pairing_digest(
        "usr_alice",
        "dev_b",
        RosterKemAlgorithm::X25519MlKem768,
        &x_alt,
        &ml_bytes,
        &dpk,
    )
    .unwrap();
    assert!(!verify_device_pairing_digest(&base_digest, &d_x));
    assert!(!verify_device_pairing_sas(&base_sas, &d_x));

    // Flip 1 bit in ML-KEM-768 PK's unconstrained 32-byte FIPS 203 `rho` seed tail
    // (bytes 1152..1184) so single-bit mutation is 100% deterministically FIPS 203 §7.2 valid.
    let mut ml_alt = ml_bytes.clone();
    ml_alt[1152] ^= 0x01;
    let d_ml = compute_device_pairing_digest(
        "usr_alice",
        "dev_b",
        RosterKemAlgorithm::X25519MlKem768,
        &x_bytes,
        &ml_alt,
        &dpk,
    )
    .unwrap();
    assert!(!verify_device_pairing_digest(&base_digest, &d_ml));

    // Substitute DPK_B.
    let other_dpk = gen_ed25519().verifying_key().unwrap();
    let d_dpk = compute_device_pairing_digest(
        "usr_alice",
        "dev_b",
        RosterKemAlgorithm::X25519MlKem768,
        &x_bytes,
        &ml_bytes,
        &other_dpk,
    )
    .unwrap();
    assert!(!verify_device_pairing_digest(&base_digest, &d_dpk));

    // Downgrade kem_alg to X25519.
    let d_alg = compute_device_pairing_digest(
        "usr_alice",
        "dev_b",
        RosterKemAlgorithm::X25519,
        &x_bytes,
        &[],
        &dpk,
    )
    .unwrap();
    assert!(!verify_device_pairing_digest(&base_digest, &d_alg));

    // Change device_id.
    let d_id = compute_device_pairing_digest(
        "usr_alice",
        "dev_c",
        RosterKemAlgorithm::X25519MlKem768,
        &x_bytes,
        &ml_bytes,
        &dpk,
    )
    .unwrap();
    assert!(!verify_device_pairing_digest(&base_digest, &d_id));
}

// ===========================================================================
// TIER 2 — F5: EnvelopeScope & Ephemeral SecretBuffer Adversarial Checks (5 Tests)
// ===========================================================================

#[test]
fn t2_f5_envelope_scope_rejects_cross_scope_unwrap_confusion() {
    let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let aad = b"usr_alice:identity_root:v1";

    let mut opts = WrapOptions::new_hybrid(aad).with_lock_policy(MemoryLockPolicy::NoLock);
    opts.scope = EnvelopeScope::IdentityRoot;
    let env = wrap_key_hybrid_with_options(rsk.seed_buffer(), kp.public_key(), opts).unwrap();

    for wrong_scope in [EnvelopeScope::Workspace, EnvelopeScope::File] {
        let mut mutated = env.clone();
        mutated.scope = wrong_scope;
        assert!(matches!(
            unwrap_key_hybrid(&mutated, &kp, aad),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
}

#[test]
fn t2_f5_envelope_scope_from_id_rejects_zero_and_unknown_ids() {
    assert_eq!(EnvelopeScope::from_id(0), None);
    assert_eq!(EnvelopeScope::from_id(4), None);
    assert_eq!(EnvelopeScope::from_id(255), None);
}

#[test]
fn t2_f5_secret_buffer_with_lock_after_purge_returns_secret_purged() {
    let mut buf = SecretBuffer::with_policy([0x99; 32], MemoryLockPolicy::BestEffort).unwrap();
    buf.purge();
    let mut called = false;
    let res = buf.with_lock(|_| {
        called = true;
        Ok(())
    });
    assert!(matches!(res, Err(CryptoError::SecretPurged)));
    assert!(!called, "closure MUST NOT execute on purged SecretBuffer");
}

#[test]
fn t2_f5_wkek_commitment_with_purged_wkek_fails_closed() {
    let mut wkek = SecretBuffer::with_policy([0x33; 32], MemoryLockPolicy::BestEffort).unwrap();
    wkek.purge();
    assert!(matches!(
        compute_wkek_key_commitment(
            &wkek,
            "ws_p",
            1,
            &[0u8; 32],
            1,
            &[0x11; 32],
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &[0x22; 32],
        ),
        Err(CryptoError::SecretPurged)
    ));
    assert!(matches!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_p",
            1,
            &[0u8; 32],
            1,
            &[0x11; 32],
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &[0x22; 32],
            &[0x44; 32],
        ),
        Err(CryptoError::SecretPurged)
    ));
}

#[test]
fn t2_f5_recovery_derivation_propagates_closure_error_without_leaking_seed() {
    let canary_seed = [0xfe; 32];
    let mut buf = SecretBuffer::with_policy(canary_seed, MemoryLockPolicy::BestEffort).unwrap();
    let err = buf
        .with_lock::<(), _>(|_| Err(CryptoError::InvalidMetadata("forced_inner_err".to_owned())))
        .unwrap_err();
    let err_msg = err.to_string();
    assert!(err_msg.contains("forced_inner_err"));
    assert!(!err_msg.contains("fefe"));
    // Buffer remains cleanly purgeable after error path.
    buf.purge();
    assert!(matches!(
        buf.with_lock(|_| Ok(())),
        Err(CryptoError::SecretPurged)
    ));
}

// ===========================================================================
// TIER 1 — F8: VEIL_REQUIRE_SIGNED_ROSTERS Config & Server Flag (5 Tests)
// ===========================================================================

#[test]
fn t1_f8_config_require_signed_rosters_defaults_false() {
    let env = base_config_env();
    let cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).expect("default cfg");
    assert!(!cfg.require_signed_rosters);
}

#[test]
fn t1_f8_config_require_signed_rosters_parses_true_and_false() {
    for raw in ["true", "TRUE", "1", "yes"] {
        let mut env = base_config_env();
        env.insert("VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(), raw.to_owned());
        let cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
        assert!(cfg.require_signed_rosters, "expected true for {raw:?}");
    }
    for raw in ["false", "FALSE", "0", "no"] {
        let mut env = base_config_env();
        env.insert("VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(), raw.to_owned());
        let cfg = ServerConfig::from_lookup(|k| env.get(k).cloned()).unwrap();
        assert!(!cfg.require_signed_rosters, "expected false for {raw:?}");
    }
}

#[tokio::test]
async fn t1_f8_server_flag_false_preserves_legacy_unbootstrapped_enroll_and_roles() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f8a@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f8a@veil.test", "Alice!Pass184", false).await;

    let dev_a = enroll_v3_device(&server, &alice, "dev_f8a", true).await;
    assert_eq!(dev_a.status, "active");

    let admin_dev = enroll_v3_device(&server, &admin, "dev_admin_f8a", true).await;
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/policies/ws_legacy_f8a/roles",
        &admin,
        Some(&admin_dev),
        Some(&json!({ "user_id": alice.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(status, 201, "legacy role assign failed: {resp}");
}

#[tokio::test]
async fn t1_f8_server_flag_true_locks_legacy_workspace_role_routes_globally() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: false,
        require_pq_hybrid_kem: false,
    })
    .await;
    let admin = provision_actor(&server, "admin_f8b@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_f8b@veil.test", "Alice!Pass184", false).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_admin_f8b", true).await;

    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/policies/ws_locked_f8b/roles",
        &admin,
        Some(&admin_dev),
        Some(&json!({ "user_id": alice.user_id, "role": "owner" })),
    )
    .await;
    assert_eq!(status, 409);
    assert_error_code(&resp, "SIGNED_AUTHORITY_REQUIRED");
}

#[tokio::test]
async fn t1_f8_server_flag_true_requires_wkek_commitment_on_manifest_create_and_rotate() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: false,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_f8c@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f8c", true).await;
    let rsk_a = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let ws = "ws_f8c";
    let wkek1 = gen_secret_32();

    // Without genesis authority, manifest create returns 403/409 (not allowed).
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f8c_noauth",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert!(
        status == 403 || status == 409,
        "unexpected status {status}: {resp}"
    );

    // Bootstrap genesis authority.
    let (_auth1, auth1_hash) =
        post_genesis_authority(&server, ws, &alice, &dev_a, &rsk_a, &[], 1).await;

    // Missing wkek_commitment -> 409 WKEK_COMMITMENT_REQUIRED.
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f8c_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(status, 409);
    assert_error_code(&resp, "WKEK_COMMITMENT_REQUIRED");

    // With valid commitment -> 201 Created.
    let now_ts = server.clock.now().timestamp();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        auth1_hash,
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
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f8c_v1",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(status, 201, "create w/ commitment failed: {resp}");

    // Rotate without wkek_commitment -> 409 WKEK_COMMITMENT_REQUIRED.
    let wkek2 = gen_secret_32();
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_f8c_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false)],
        })),
    )
    .await;
    assert_eq!(status, 409);
    assert_error_code(&resp, "WKEK_COMMITMENT_REQUIRED");

    // Rotate with valid chained commitment -> 200 OK.
    let comm2 = build_signed_commitment(
        &wkek2,
        ws,
        2,
        comm1_hash,
        1,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a],
        &alice.user_id,
        1,
        1,
        Some(&dev_a.device_id),
        &dev_a.dsk,
        now_ts,
    );
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_f8c_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm2),
        })),
    )
    .await;
    assert_eq!(status, 200, "rotate w/ commitment failed: {resp}");
}

// ===========================================================================
// TIER 1 — F9: POST /v1/identity/root (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t1_f9_identity_root_registers_gen1_and_genesis_roster_atomically() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f9a@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f9a", true).await;
    let rsk_a = gen_ed25519();

    let (_stmt, stmt_hash, resp) =
        register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;
    assert_eq!(resp["root_identity"]["root_generation"], 1);
    assert_eq!(resp["root_identity"]["current_roster_seq"], 1);
    assert_eq!(
        resp["root_identity"]["root_public_key_b64"],
        BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes())
    );
    assert_eq!(
        resp["roster_statement"]["statement_hash_hex"],
        hex::encode(stmt_hash)
    );

    // Reflected in GET /v1/devices.
    let (status, list) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(list["root_identity"]["root_generation"], 1);
    assert_eq!(
        list["roster_statement"]["statement_hash_hex"],
        hex::encode(stmt_hash)
    );
}

#[tokio::test]
async fn t1_f9_identity_root_with_multiple_pre_existing_active_devices() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f9b@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f9b_1", true).await;
    let alice2 = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &alice2, "dev_f9b_2", false).await;
    assert_eq!(dev_a.status, "active");
    assert_eq!(dev_b.status, "active");

    let rsk_a = gen_ed25519();
    let (_stmt, _h, resp) =
        register_root_with_devices(&server, &alice, &dev_a, &[&dev_a, &dev_b], &rsk_a).await;
    let entries = resp["roster_statement"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["device_id"], "dev_f9b_1");
    assert_eq!(entries[1]["device_id"], "dev_f9b_2");
}

#[tokio::test]
async fn t1_f9_identity_root_records_tamper_evident_audit_entry() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f9c@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f9c", true).await;
    let rsk_a = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let entries = server.verify_full_audit_chain().await;
    assert!(
        entries
            .iter()
            .any(|e| e.action.contains("identity_root") && e.actor_user_id == alice.user_id),
        "expected identity_root audit entry in {:?}",
        entries.iter().map(|e| &e.action).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn t1_f9_identity_root_enforces_dpop_when_require_device_pop_true() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: false,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_f9d@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f9d", true).await;
    let rsk_a = gen_ed25519();

    let (_stmt, _h, resp) =
        register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;
    assert_eq!(resp["root_identity"]["root_generation"], 1);
}

#[tokio::test]
async fn t1_f9_identity_root_subsequent_enroll_becomes_pending_approval() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f9e@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f9e_1", true).await;
    let rsk_a = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &alice_s2, "dev_f9e_2", true).await;
    assert_eq!(dev_b.status, "pending_approval");
}

// ===========================================================================
// TIER 1 — F10: POST /v1/identity/roster & Scoped pending_approval DPoP (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t1_f10_roster_approve_pending_device_transitions_to_active() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f10a@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f10a_1", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) = register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &alice_s2, "dev_f10a_2", true).await;
    assert_eq!(dev_b.status, "pending_approval");

    let stmt2 = sign_device_roster_statement(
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
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&stmt2)),
    )
    .await;
    assert_eq!(status, 201, "approve pending failed: {resp}");
    assert_eq!(resp["activated_device_ids"], json!(["dev_f10a_2"]));

    // dev_b can now make normal DPoP requests.
    let (status, pk_resp) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id={}",
            alice.user_id, dev_b.device_id
        ),
        &alice_s2,
        Some(&dev_b),
        None,
    )
    .await;
    assert_eq!(status, 200, "approved dev_b DPoP failed: {pk_resp}");
    assert_eq!(pk_resp["devices"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn t1_f10_roster_revoke_device_atomically_kills_sessions_and_stales_workspaces() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f10b@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_f10b_1", true).await;
    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &alice_s2, "dev_f10b_2", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) =
        register_root_with_devices(&server, &alice, &dev_a, &[&dev_a, &dev_b], &rsk_a).await;

    let ws = "ws_f10b";
    let (_auth, ah1) = post_genesis_authority(&server, ws, &alice, &dev_a, &rsk_a, &[], 1).await;
    let wkek = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek,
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
    let (status, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f10b_v1",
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
    assert_eq!(status, 201);

    // Revoke dev_b via roster seq=2.
    let rev_ts = server.clock.now().timestamp();
    let stmt2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: rev_ts,
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&stmt2)),
    )
    .await;
    assert_eq!(status, 201, "revoke via roster failed: {resp}");
    assert_eq!(resp["revoked_device_ids"], json!(["dev_f10b_2"]));
    assert!(resp["revoked_sessions"].as_u64().unwrap() >= 1);
    assert_eq!(resp["affected_stale_workspace_ids"], json!([ws]));

    // dev_b's bound session is dead (401).
    let (s_dead, _) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&alice_s2),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(s_dead, 401);
}

#[tokio::test]
async fn t1_f10_roster_scoped_pending_dpop_condition_a_zero_active_devices() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f10c@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_admin_f10c", true).await;

    let alice = provision_actor(&server, "alice_f10c@veil.test", "Alice!Pass184", false).await;
    let dev_old = enroll_v3_device(&server, &alice, "dev_f10c_old", true).await;
    let rsk1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_old, &[&dev_old], &rsk1).await;

    // Reset root -> 0 active devices, root_generation = 2.
    let rsk2 = gen_ed25519();
    let (status, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(status, 200);

    // Fresh unbound session enrolls dev_new (pending_approval), then activates via scoped DPoP condition (a).
    let alice_fresh = login_additional_session(&server, &alice).await;
    let dev_new = enroll_v3_device(&server, &alice_fresh, "dev_f10c_new", true).await;
    assert_eq!(dev_new.status, "pending_approval");

    let stmt_g2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_new.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk2,
    )
    .unwrap();
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice_fresh,
        Some(&dev_new),
        Some(&roster_statement_to_json(&stmt_g2)),
    )
    .await;
    assert_eq!(status, 201, "condition (a) failed: {resp}");
    assert_eq!(resp["activated_device_ids"], json!(["dev_f10c_new"]));
    assert_eq!(resp["session_bound_device_id"], "dev_f10c_new");

    // Subsequent normal DPoP works cleanly.
    let (s_ok, _) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id={}",
            alice.user_id, dev_new.device_id
        ),
        &alice_fresh,
        Some(&dev_new),
        None,
    )
    .await;
    assert_eq!(s_ok, 200);
}

#[tokio::test]
async fn t1_f10_roster_scoped_pending_dpop_condition_b_single_device_loss_recovery() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f10d@veil.test", "Alice!Pass184", false).await;
    let dev_lost = enroll_v3_device(&server, &alice, "dev_f10d_lost", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) =
        register_root_with_devices(&server, &alice, &dev_lost, &[&dev_lost], &rsk_a).await;

    let ws = "ws_f10d";
    let (_auth, ah1) = post_genesis_authority(&server, ws, &alice, &dev_lost, &rsk_a, &[], 1).await;
    let wkek = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_lost],
        &alice.user_id,
        1,
        1,
        Some(&dev_lost.device_id),
        &dev_lost.dsk,
        server.clock.now().timestamp(),
    );
    let (status, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_lost),
        Some(&json!({
            "current_blob_id": "blob_f10d_v1",
            "key_version": 1,
            "device_id": dev_lost.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek, &dev_lost, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(status, 201);

    // Recovery session enrolls dev_rec (pending_approval) and revokes dev_lost simultaneously.
    let alice_rec = login_additional_session(&server, &alice).await;
    let dev_rec = enroll_v3_device(&server, &alice_rec, "dev_f10d_rec", true).await;
    assert_eq!(dev_rec.status, "pending_approval");

    let rev_ts = server.clock.now().timestamp();
    let mut entries = vec![
        dev_lost.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
        dev_rec.to_roster_entry(RosterDeviceStatus::Active, None),
    ];
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let stmt2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: rev_ts,
            entries,
        },
        &rsk_a,
    )
    .unwrap();
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice_rec,
        Some(&dev_rec),
        Some(&roster_statement_to_json(&stmt2)),
    )
    .await;
    assert_eq!(status, 201, "condition (b) recovery failed: {resp}");
    assert_eq!(resp["revoked_device_ids"], json!(["dev_f10d_lost"]));
    assert_eq!(resp["activated_device_ids"], json!(["dev_f10d_rec"]));
    assert_eq!(resp["affected_stale_workspace_ids"], json!([ws]));
    assert_eq!(resp["session_bound_device_id"], "dev_f10d_rec");

    // Old lost session immediately revoked.
    let (s_old, _) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(s_old, 401);
}

#[tokio::test]
async fn t1_f10_roster_multi_step_append_and_delta_query_consistency() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f10e@veil.test", "Alice!Pass184", false).await;
    let dev_1 = enroll_v3_device(&server, &alice, "dev_1", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) = register_root_with_devices(&server, &alice, &dev_1, &[&dev_1], &rsk_a).await;

    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_2 = enroll_v3_device(&server, &alice_s2, "dev_2", true).await;
    let dev_3 = enroll_v3_device(&server, &alice_s2, "dev_3", true).await;
    let dev_4 = enroll_v3_device(&server, &alice_s2, "dev_4", true).await;

    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h2 = hash_device_roster_statement(&s2).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_1),
        Some(&roster_statement_to_json(&s2)),
    )
    .await;
    assert_eq!(st, 201);

    let s3 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_2.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_3.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h3 = hash_device_roster_statement(&s3).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_1),
        Some(&roster_statement_to_json(&s3)),
    )
    .await;
    assert_eq!(st, 201);

    let s4 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            prev_hash: h3,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_2.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_3.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_4.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h4 = hash_device_roster_statement(&s4).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_1),
        Some(&roster_statement_to_json(&s4)),
    )
    .await;
    assert_eq!(st, 201);

    let (status, delta) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices?since_roster_seq=2",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(delta["roster_statement"]["roster_seq"], 4);
    assert_eq!(
        delta["roster_statement"]["statement_hash_hex"],
        hex::encode(h4)
    );
    let stmts = delta["roster_statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 2);
    assert_eq!(stmts[0]["roster_seq"], 3);
    assert_eq!(stmts[0]["statement_hash_hex"], hex::encode(h3));
    assert_eq!(stmts[1]["roster_seq"], 4);
    assert_eq!(stmts[1]["prev_hash_hex"], hex::encode(h3));
    server.verify_full_audit_chain().await;
}

// ===========================================================================
// TIER 1 — F11: POST /v1/identity/root/reset (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t1_f11_root_reset_increments_generation_revokes_all_and_stales_workspaces() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f11a@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_f11a", true).await;

    let alice = provision_actor(&server, "alice_f11a@veil.test", "Alice!Pass184", false).await;
    let dev_1 = enroll_v3_device(&server, &alice, "dev_a1_f11a", true).await;
    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_2 = enroll_v3_device(&server, &alice_s2, "dev_a2_f11a", true).await;
    let rsk1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_1, &[&dev_1, &dev_2], &rsk1).await;

    for ws in ["ws_f11a_1", "ws_f11a_2"] {
        let (_a, ah1) = post_genesis_authority(&server, ws, &alice, &dev_1, &rsk1, &[], 1).await;
        let wkek = gen_secret_32();
        let comm1 = build_signed_commitment(
            &wkek,
            ws,
            1,
            [0u8; 32],
            1,
            ah1,
            WkekWrapPosture::StrictPqHybrid,
            &[&dev_1],
            &alice.user_id,
            1,
            1,
            Some(&dev_1.device_id),
            &dev_1.dsk,
            server.clock.now().timestamp(),
        );
        let (st, _) = send_dpop_json(
            &server,
            Method::POST,
            &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
            &alice,
            Some(&dev_1),
            Some(&json!({
                "current_blob_id": format!("blob_{ws}"),
                "key_version": 1,
                "device_id": dev_1.device_id,
                "envelopes": [build_wrapped_envelope_json(&wkek, &dev_1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
                "wkek_commitment": wkek_commitment_to_json(&comm1),
            })),
        )
        .await;
        assert_eq!(st, 201);
    }

    let rsk2 = gen_ed25519();
    let (status, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(status, 200, "root reset failed: {resp}");
    assert_eq!(resp["root_identity"]["root_generation"], 2);
    assert_eq!(resp["root_identity"]["current_roster_seq"], 0);
    assert!(resp["revoked_devices"].as_u64().unwrap() >= 2);
    assert!(resp["revoked_sessions"].as_u64().unwrap() >= 2);
    assert_eq!(
        resp["affected_stale_workspace_ids"],
        json!(["ws_f11a_1", "ws_f11a_2"])
    );

    // Both old sessions immediately return 401.
    for old_sess in [&alice, &alice_s2] {
        let (st, _) = send_request_opts(
            &server,
            Method::GET,
            "/v1/devices",
            Some(old_sess),
            false,
            None,
            None,
        )
        .await;
        assert_eq!(st, 401);
    }
}

#[tokio::test]
async fn t1_f11_root_reset_preserves_historical_gen1_roster_chain_read_only() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f11b@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_f11b", true).await;

    let alice = provision_actor(&server, "alice_f11b@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f11b@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_a_f11b", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_b_f11b", true).await;
    let rsk_a1 = gen_ed25519();
    let rsk_b = gen_ed25519();
    let (_s1, h1, _) =
        register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a1).await;
    register_root_with_devices(&server, &bob, &dev_b, &[&dev_b], &rsk_b).await;

    let ws = "ws_f11b";
    post_genesis_authority(
        &server,
        ws,
        &alice,
        &dev_a,
        &rsk_a1,
        &[(&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b)],
        1,
    )
    .await;

    let rsk_a2 = gen_ed25519();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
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
    assert_eq!(st, 200);

    // Bob (active workspace member) fetches Alice's historical gen=1 roster chain intact.
    let (st, hist) = send_request_opts(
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
    assert_eq!(st, 200, "historical roster failed: {hist}");
    let stmts = hist["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1);
    assert_eq!(stmts[0]["root_generation"], 1);
    assert_eq!(stmts[0]["roster_seq"], 1);
    assert_eq!(stmts[0]["statement_hash_hex"], hex::encode(h1));
    assert_eq!(
        stmts[0]["root_pk_b64"],
        BASE64_STANDARD.encode(rsk_a1.verifying_key().unwrap().as_bytes())
    );
}

#[tokio::test]
async fn t1_f11_root_reset_followed_by_first_device_enroll_and_gen2_activation() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f11c@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_f11c", true).await;
    let alice = provision_actor(&server, "alice_f11c@veil.test", "Alice!Pass184", false).await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_g1_f11c", true).await;
    let rsk1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev1, &[&dev1], &rsk1).await;

    let rsk2 = gen_ed25519();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200);

    let alice_g2 = login_additional_session(&server, &alice).await;
    let dev_g2 = enroll_v3_device(&server, &alice_g2, "dev_g2_f11c", true).await;
    assert_eq!(dev_g2.status, "pending_approval");

    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_g2.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk2,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice_g2,
        Some(&dev_g2),
        Some(&roster_statement_to_json(&stmt)),
    )
    .await;
    assert_eq!(st, 201, "gen2 activation failed: {resp}");

    let (st, list) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&alice_g2),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(list["root_identity"]["root_generation"], 2);
    assert_eq!(list["roster_statement"]["roster_seq"], 1);
}

#[tokio::test]
async fn t1_f11_root_reset_multiple_sequential_resets_gen_1_to_2_to_3() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f11d@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_f11d", true).await;
    let alice = provision_actor(&server, "alice_f11d@veil.test", "Alice!Pass184", false).await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_f11d_1", true).await;
    let rsk1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev1, &[&dev1], &rsk1).await;

    let rsk2 = gen_ed25519();
    let (st, r2) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(r2["root_identity"]["root_generation"], 2);
    assert_eq!(r2["root_identity"]["current_roster_seq"], 0);

    let rsk3 = gen_ed25519();
    let (st, r3) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk3.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(r3["root_identity"]["root_generation"], 3);
    assert_eq!(r3["root_identity"]["current_roster_seq"], 0);
}

#[tokio::test]
async fn t1_f11_root_reset_records_audit_entry_with_stale_workspaces() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_f11e@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_f11e", true).await;
    let alice = provision_actor(&server, "alice_f11e@veil.test", "Alice!Pass184", false).await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_f11e", true).await;
    let rsk1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev1, &[&dev1], &rsk1).await;

    let ws = "ws_f11e";
    let (_a, ah1) = post_genesis_authority(&server, ws, &alice, &dev1, &rsk1, &[], 1).await;
    let wkek = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev1],
        &alice.user_id,
        1,
        1,
        Some(&dev1.device_id),
        &dev1.dsk,
        server.clock.now().timestamp(),
    );
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev1),
        Some(&json!({
            "current_blob_id": "blob_f11e",
            "key_version": 1,
            "device_id": dev1.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek, &dev1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let rsk2 = gen_ed25519();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(resp["affected_stale_workspace_ids"], json!([ws]));

    let entries = server.verify_full_audit_chain().await;
    assert!(
        entries.iter().any(|e| {
            e.action.contains("root_reset") || e.action.contains("identity_root_reset")
        }),
        "expected root reset audit entry"
    );
}

// ===========================================================================
// TIER 1 — F15: Updated Enroll / Devices / Public Keys / PendingApproval (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t1_f15_enroll_returns_pending_approval_when_root_exists_and_skips_session_bind() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f15a@veil.test", "Alice!Pass184", false).await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_f15a_1", true).await;
    let rsk = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev1, &[&dev1], &rsk).await;

    // Fresh unbound session enrolls dev_b (pending) AND can enroll dev_c on the SAME session (proving session stayed unbound!).
    let fresh = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &fresh, "dev_f15a_2", true).await;
    assert_eq!(dev_b.status, "pending_approval");
    let dev_c = enroll_v3_device(&server, &fresh, "dev_f15a_3", true).await;
    assert_eq!(dev_c.status, "pending_approval");
}

#[tokio::test]
async fn t1_f15_enroll_returns_active_when_no_root_identity_rolling_compat() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f15b@veil.test", "Alice!Pass184", false).await;
    let dev = enroll_v3_device(&server, &alice, "dev_f15b", true).await;
    assert_eq!(dev.status, "active");
}

#[tokio::test]
async fn t1_f15_get_devices_returns_roster_head_and_since_roster_seq_delta() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f15c@veil.test", "Alice!Pass184", false).await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_f15c_1", true).await;
    let rsk = gen_ed25519();
    let (_s1, h1, _) = register_root_with_devices(&server, &alice, &dev1, &[&dev1], &rsk).await;

    let fresh = login_additional_session(&server, &alice).await;
    let dev2 = enroll_v3_device(&server, &fresh, "dev_f15c_2", true).await;
    let dev3 = enroll_v3_device(&server, &fresh, "dev_f15c_3", true).await;

    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk,
    )
    .unwrap();
    let h2 = hash_device_roster_statement(&s2).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev1),
        Some(&roster_statement_to_json(&s2)),
    )
    .await;
    assert_eq!(st, 201);

    let s3 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev2.to_roster_entry(RosterDeviceStatus::Active, None),
                dev3.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev1),
        Some(&roster_statement_to_json(&s3)),
    )
    .await;
    assert_eq!(st, 201);

    let (st, body) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices?since_roster_seq=1",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(body["root_identity"]["root_generation"], 1);
    assert_eq!(body["roster_statement"]["roster_seq"], 3);
    let delta = body["roster_statements"].as_array().unwrap();
    assert_eq!(delta.len(), 2);
    assert_eq!(delta[0]["roster_seq"], 2);
    assert_eq!(delta[1]["roster_seq"], 3);
}

#[tokio::test]
async fn t1_f15_get_user_public_keys_returns_roster_and_excludes_pending_from_active_set() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f15d@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_f15d@veil.test", "Bob!Pass18499", false).await;
    let dev_a1 = enroll_v3_device(&server, &alice, "dev_f15d_a1", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_f15d_b1", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a1, &[&dev_a1], &rsk_a).await;
    register_root_with_devices(&server, &bob, &dev_b1, &[&dev_b1], &rsk_b).await;

    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_a2_pending = enroll_v3_device(&server, &alice_s2, "dev_f15d_a2", true).await;
    assert_eq!(dev_a2_pending.status, "pending_approval");

    let ws = "ws_f15d";
    post_genesis_authority(
        &server,
        ws,
        &alice,
        &dev_a1,
        &rsk_a,
        &[(&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b)],
        1,
    )
    .await;

    let (st, resp) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id={}&workspace_id={ws}&since_roster_seq=0",
            alice.user_id, dev_b1.device_id
        ),
        &bob,
        Some(&dev_b1),
        None,
    )
    .await;
    assert_eq!(st, 200, "public keys fetch failed: {resp}");
    let devs = resp["devices"].as_array().unwrap();
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0]["device_id"], "dev_f15d_a1");
    assert_eq!(resp["roster_statement"]["roster_seq"], 1);
    assert_eq!(resp["roster_statements"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn t1_f15_pending_device_can_be_revoked_cleanly() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_f15e@veil.test", "Alice!Pass184", false).await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_f15e_1", true).await;
    let rsk = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev1, &[&dev1], &rsk).await;

    let fresh = login_additional_session(&server, &alice).await;
    let dev_pending = enroll_v3_device(&server, &fresh, "dev_f15e_pending", true).await;
    assert_eq!(dev_pending.status, "pending_approval");

    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/devices/{}/revoke", dev_pending.device_id),
        &alice,
        Some(&dev1),
        None,
    )
    .await;
    assert_eq!(st, 200, "revoke pending device failed: {resp}");
    assert_eq!(resp["status"], "revoked");
    assert_eq!(resp["affected_stale_workspace_ids"], json!([]));
}

// ===========================================================================
// TIER 2 — F8: VEIL_REQUIRE_SIGNED_ROSTERS Adversarial & Boundary (5 Tests)
// ===========================================================================

#[test]
fn t2_f8_config_rejects_invalid_boolean_strings_fail_closed() {
    for bad in ["on", "off", "2", "tru", "enabled", "maybe", "invalid"] {
        let mut env = base_config_env();
        env.insert("VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(), bad.to_owned());
        let res = ServerConfig::from_lookup(|k| env.get(k).cloned());
        assert!(
            matches!(res, Err(CoreError::InvalidConfig(_))),
            "expected InvalidConfig for {bad:?}, got {res:?}"
        );
    }
}

#[test]
fn t2_f8_config_trims_whitespace_and_empty_defaults_false_matching_device_pop() {
    for (raw, expected) in [
        (" true ", Ok(true)),
        (" false\n", Ok(false)),
        ("", Ok(false)),
        ("   ", Ok(false)),
        (" yes! ", Err(())),
    ] {
        let mut env_sr = base_config_env();
        env_sr.insert("VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(), raw.to_owned());
        let res_sr = ServerConfig::from_lookup(|k| env_sr.get(k).cloned());

        let mut env_pop = base_config_env();
        env_pop.insert("VEIL_REQUIRE_DEVICE_POP".to_owned(), raw.to_owned());
        let res_pop = ServerConfig::from_lookup(|k| env_pop.get(k).cloned());

        if let Ok(b) = expected {
            assert_eq!(res_sr.unwrap().require_signed_rosters, b);
            assert_eq!(res_pop.unwrap().require_device_pop, b);
        } else {
            assert!(matches!(res_sr, Err(CoreError::InvalidConfig(_))));
            assert!(matches!(res_pop, Err(CoreError::InvalidConfig(_))));
        }
    }
}

#[tokio::test]
async fn t2_f8_flag_true_still_allows_resource_scoped_non_manifest_roles() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: false,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_t2f8c@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f8c@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_a_t2f8c", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_b_t2f8c", true).await;
    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;
    register_root_with_devices(&server, &bob, &dev_b, &[&dev_b], &rsk_b).await;

    let ws = "ws_t2f8c";
    post_genesis_authority(
        &server,
        ws,
        &alice,
        &dev_a,
        &rsk_a,
        &[(&bob.user_id, WorkspaceAuthorityRole::Viewer, &rsk_b)],
        1,
    )
    .await;

    let (st, resp) = send_dpop_json(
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
    assert_eq!(st, 201, "resource-scoped role failed: {resp}");
}

#[tokio::test]
async fn t2_f8_flag_true_blocks_legacy_delete_and_post_revoke_workspace_roles() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: false,
        require_pq_hybrid_kem: false,
    })
    .await;
    let admin = provision_actor(&server, "admin_t2f8d@veil.test", "Admin!Pass184", true).await;
    let bob = provision_actor(&server, "bob_t2f8d@veil.test", "Bob!Pass18499", false).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_t2f8d", true).await;

    let (st1, r1) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/policies/ws_t2f8d/roles/revoke",
        &admin,
        Some(&admin_dev),
        Some(&json!({ "user_id": bob.user_id })),
    )
    .await;
    assert_eq!(st1, 409);
    assert_error_code(&r1, "SIGNED_AUTHORITY_REQUIRED");

    let (st2, r2) = send_dpop_json(
        &server,
        Method::DELETE,
        &format!("/v1/policies/ws_t2f8d/roles/{}", bob.user_id),
        &admin,
        Some(&admin_dev),
        None,
    )
    .await;
    assert_eq!(st2, 409);
    assert_error_code(&r2, "SIGNED_AUTHORITY_REQUIRED");
}

#[tokio::test]
async fn t2_f8_flag_false_still_enforces_lockout_once_genesis_authority_exists() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_t2f8e@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_t2f8e@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f8e@veil.test", "Bob!Pass18499", false).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_t2f8e", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_a_t2f8e", true).await;
    let rsk_a = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    post_genesis_authority(&server, "ws_signed_f8e", &alice, &dev_a, &rsk_a, &[], 1).await;

    let (st_signed, r_signed) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/policies/ws_signed_f8e/roles",
        &admin,
        Some(&admin_dev),
        Some(&json!({ "user_id": bob.user_id, "role": "editor" })),
    )
    .await;
    assert_eq!(st_signed, 409);
    assert_error_code(&r_signed, "SIGNED_AUTHORITY_REQUIRED");

    let (st_legacy, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/policies/ws_legacy_f8e/roles",
        &admin,
        Some(&admin_dev),
        Some(&json!({ "user_id": bob.user_id, "role": "editor" })),
    )
    .await;
    assert_eq!(st_legacy, 201);
}

// ===========================================================================
// TIER 2 — F9: POST /v1/identity/root Adversarial & Boundary (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t2_f9_identity_root_duplicate_registration_returns_409() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f9a@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f9a", true).await;
    let rsk_a = gen_ed25519();
    let (stmt, _, _) = register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes()),
            "genesis_statement": roster_statement_to_json(&stmt),
        })),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "ROOT_IDENTITY_ALREADY_EXISTS");
}

#[tokio::test]
async fn t2_f9_identity_root_rejects_bad_signature_or_mismatched_rpk() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f9b@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f9b", true).await;
    let rsk_a = gen_ed25519();
    let rsk_other = gen_ed25519();

    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();

    // Mismatched root_public_key_b64 vs statement root_pk.
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_other.verifying_key().unwrap().as_bytes()),
            "genesis_statement": roster_statement_to_json(&stmt),
        })),
    )
    .await;
    assert_eq!(st, 400);

    // Small-order RPK rejected.
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(BAD_ED25519_PUBLIC_KEYS[1]),
            "genesis_statement": roster_statement_to_json(&stmt),
        })),
    )
    .await;
    assert_eq!(st, 400);

    // Phase-2 ed25519-mldsa65 rejected fail-closed.
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519-mldsa65",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes()),
            "pq_signing_pk_b64": BASE64_STANDARD.encode(vec![0xaa; 1_952]),
            "genesis_statement": roster_statement_to_json(&stmt),
        })),
    )
    .await;
    assert_eq!(st, 400);

    // Bad signature rejected.
    let mut bad_stmt = roster_statement_to_json(&stmt);
    bad_stmt["signature_b64"] = Value::String(BASE64_STANDARD.encode([0x55u8; 64]));
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes()),
            "genesis_statement": bad_stmt,
        })),
    )
    .await;
    assert_eq!(st, 400);

    // Confirm zero DB row created (root still absent).
    let (st_list, list) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_list, 200);
    assert!(list["root_identity"].is_null());
}

#[tokio::test]
async fn t2_f9_identity_root_rejects_wrong_seq_gen_or_nonzero_prev_hash() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f9c@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f9c", true).await;
    let rsk_a = gen_ed25519();
    let rpk_b64 = BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes());

    // root_generation = 2.
    let bad_gen = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": rpk_b64,
            "genesis_statement": roster_statement_to_json(&bad_gen),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // roster_seq = 2.
    let bad_seq = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: [0x11; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": rpk_b64,
            "genesis_statement": roster_statement_to_json(&bad_seq),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // Wrong user_id inside statement -> 403 FORBIDDEN (or 400).
    let wrong_uid = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_someone_else".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": rpk_b64,
            "genesis_statement": roster_statement_to_json(&wrong_uid),
        })),
    )
    .await;
    assert!(st == 403 || st == 400);
}

#[tokio::test]
async fn t2_f9_identity_root_rejects_genesis_device_key_mismatch_vs_enrolled_devices() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f9d@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f9d_a", true).await;
    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &alice_s2, "dev_t2f9d_b", true).await;
    let rsk_a = gen_ed25519();
    let rpk_b64 = BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes());

    // 1) Mismatched X25519 key for dev_a.
    let mut bad_a = dev_a.to_roster_entry(RosterDeviceStatus::Active, None);
    bad_a.public_key_x25519[0] ^= 0xff;
    let stmt_bad_pk = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                bad_a,
                dev_b.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": rpk_b64,
            "genesis_statement": roster_statement_to_json(&stmt_bad_pk),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // 2) Omitting enrolled active dev_b.
    let stmt_omit = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": rpk_b64,
            "genesis_statement": roster_statement_to_json(&stmt_omit),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // 3) Phantom unenrolled device dev_z.
    let (phantom, _, _) = make_pq_roster_entry(
        "dev_t2f9d_z",
        RosterDeviceStatus::Active,
        dev_a.enrolled_at,
        None,
    );
    let stmt_phantom = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b.to_roster_entry(RosterDeviceStatus::Active, None),
                phantom,
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "signature_algorithm": "ed25519",
            "root_public_key_b64": rpk_b64,
            "genesis_statement": roster_statement_to_json(&stmt_phantom),
        })),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");
}

#[tokio::test]
async fn t2_f9_identity_root_requires_step_up_and_valid_dpop() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: false,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_t2f9e@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f9e", true).await;
    let rsk_a = gen_ed25519();
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let body = json!({
        "signature_algorithm": "ed25519",
        "root_public_key_b64": BASE64_STANDARD.encode(rsk_a.verifying_key().unwrap().as_bytes()),
        "genesis_statement": roster_statement_to_json(&stmt),
    });

    // Missing step-up -> 403 TOTP_STEP_UP_REQUIRED.
    let (st, resp) = send_request_opts(
        &server,
        Method::POST,
        "/v1/identity/root",
        Some(&alice),
        false,
        Some(&dev_a),
        Some(&body),
    )
    .await;
    assert_eq!(st, 403);
    assert_error_code(&resp, "TOTP_STEP_UP_REQUIRED");

    // Missing DPoP -> 401 DPOP_PROOF_MISSING.
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root",
        &alice,
        None,
        Some(&body),
    )
    .await;
    assert_eq!(st, 401);
    assert_error_code(&resp, "DPOP_PROOF_MISSING");

    // Forged DPoP signature -> 401 DPOP_PROOF_INVALID.
    let forged_resp = server
        .client
        .post(format!("{}/v1/identity/root", server.base_url))
        .header("authorization", format!("Bearer {}", alice.access_token))
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header(DEVICE_ID_HEADER, &dev_a.device_id)
        .header(
            DPOP_HEADER,
            format!(
                "v1.{}.{}.{}",
                server.clock.now().timestamp(),
                URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes()),
                URL_SAFE_NO_PAD.encode([0x42u8; 64]),
            ),
        )
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(forged_resp.status().as_u16(), 401);
    let forged_json: Value = forged_resp.json().await.unwrap();
    assert_error_code(&forged_json, "DPOP_PROOF_INVALID");
}

// ===========================================================================
// TIER 2 — F10: POST /v1/identity/roster Adversarial & Boundary (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t2_f10_roster_pending_dpop_rejected_when_other_active_device_not_revoked() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f10a@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f10a_a", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) = register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let fresh = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &fresh, "dev_t2f10a_b", true).await;
    assert_eq!(dev_b.status, "pending_approval");
    let dev_c = enroll_v3_device(&server, &fresh, "dev_t2f10a_c", true).await;
    assert_eq!(dev_c.status, "pending_approval");

    // dev_b tries to activate itself while leaving dev_a Active -> 403 DPOP_DEVICE_REVOKED.
    let stmt2_bad = sign_device_roster_statement(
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
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &fresh,
        Some(&dev_b),
        Some(&roster_statement_to_json(&stmt2_bad)),
    )
    .await;
    assert_eq!(st, 403);
    assert_error_code(&resp, "DPOP_DEVICE_REVOKED");

    // CC-04(c): dev_b submits a valid RSK_u-signed roster revoking ALL active devices (dev_a)
    // and activating ONLY a different pending device (dev_c), leaving dev_b unactivated ->
    // MUST be rejected with 403 DPOP_DEVICE_REVOKED, atomically rolled back, and keep `fresh` unbound.
    let cc04c_rev_ts = server.clock.now().timestamp();
    let stmt2_cc04c = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: cc04c_rev_ts,
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Revoked, Some(cc04c_rev_ts)),
                dev_c.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st_cc04c, resp_cc04c) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &fresh,
        Some(&dev_b),
        Some(&roster_statement_to_json(&stmt2_cc04c)),
    )
    .await;
    assert_eq!(
        st_cc04c, 403,
        "CC-04(c): pending device activating a different pending device must be rejected: {resp_cc04c}"
    );
    assert_error_code(&resp_cc04c, "DPOP_DEVICE_REVOKED");

    // Verify atomic rollback: dev_a remains active, dev_b and dev_c remain pending_approval, roster_seq stays 1.
    let (st_devs, devs_resp) = send_dpop_json(
        &server,
        Method::GET,
        "/v1/devices",
        &alice,
        Some(&dev_a),
        None,
    )
    .await;
    assert_eq!(
        st_devs, 200,
        "GET /v1/devices after CC-04(c) failed: {devs_resp}"
    );
    assert_eq!(devs_resp["roster_statement"]["roster_seq"], 1);
    let devices = devs_resp["devices"].as_array().unwrap();
    let status_of = |id: &str| {
        devices
            .iter()
            .find(|d| d["device_id"] == id)
            .and_then(|d| d["status"].as_str())
            .unwrap()
            .to_owned()
    };
    assert_eq!(status_of("dev_t2f10a_a"), "active");
    assert_eq!(status_of("dev_t2f10a_b"), "pending_approval");
    assert_eq!(status_of("dev_t2f10a_c"), "pending_approval");

    // Session MUST still be unbound: now revoke dev_a and activate dev_b using SAME fresh session -> 201!
    let rev_ts = server.clock.now().timestamp();
    let stmt2_ok = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: rev_ts,
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
                dev_b.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &fresh,
        Some(&dev_b),
        Some(&roster_statement_to_json(&stmt2_ok)),
    )
    .await;
    assert_eq!(
        st, 201,
        "retry with full revocation on unbound session failed: {resp}"
    );
    assert_eq!(resp["session_bound_device_id"], "dev_t2f10a_b");
}

#[tokio::test]
async fn t2_f10_roster_pending_dpop_rejected_when_only_subset_of_active_devices_revoked() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f10b@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f10b_a", true).await;
    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &alice_s2, "dev_t2f10b_b", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) =
        register_root_with_devices(&server, &alice, &dev_a, &[&dev_a, &dev_b], &rsk_a).await;

    let alice_s3 = login_additional_session(&server, &alice).await;
    let dev_c = enroll_v3_device(&server, &alice_s3, "dev_t2f10b_c", true).await;
    assert_eq!(dev_c.status, "pending_approval");

    // Revoke ONLY dev_a, leave dev_b active -> MUST fail 403 DPOP_DEVICE_REVOKED and roll back!
    let rev_ts = server.clock.now().timestamp();
    let partial = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: rev_ts,
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
                dev_b.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_c.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice_s3,
        Some(&dev_c),
        Some(&roster_statement_to_json(&partial)),
    )
    .await;
    assert_eq!(st, 403);
    assert_error_code(&resp, "DPOP_DEVICE_REVOKED");

    // Confirm atomic rollback: dev_a and dev_b are BOTH still active, roster head still seq=1.
    let (st_dev, list) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_dev, 200);
    assert_eq!(list["roster_statement"]["roster_seq"], 1);
    let active_count = list["devices"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["status"] == "active")
        .count();
    assert_eq!(active_count, 2);
}

#[tokio::test]
async fn t2_f10_roster_rejects_sequence_conflict_and_prev_hash_mismatch() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f10c@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f10c_a", true).await;
    let rsk_a = gen_ed25519();
    let (s1, h1, _) = register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    // Duplicate seq=1 -> 409 ROSTER_SEQUENCE_CONFLICT.
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s1)),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "ROSTER_SEQUENCE_CONFLICT");

    // Gap seq=3 -> 409 ROSTER_SEQUENCE_CONFLICT.
    let gap = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&gap)),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "ROSTER_SEQUENCE_CONFLICT");

    // Wrong prev_hash on seq=2 -> 400 DEVICE_ROSTER_INVALID.
    let bad_prev = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: [0xee; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&bad_prev)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");
}

#[tokio::test]
async fn t2_f10_roster_rejects_tombstone_resurrection_dropped_device_and_pq_downgrade() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f10d@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f10d_a", true).await;
    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &alice_s2, "dev_t2f10d_b", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) =
        register_root_with_devices(&server, &alice, &dev_a, &[&dev_a, &dev_b], &rsk_a).await;

    // Revoke dev_b at seq=2.
    let rev_ts = server.clock.now().timestamp();
    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: rev_ts,
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let h2 = hash_device_roster_statement(&s2).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s2)),
    )
    .await;
    assert_eq!(st, 201);

    // 1) Resurrect dev_b -> 400 DEVICE_ROSTER_INVALID.
    let s3_res = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: rev_ts + 10,
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s3_res)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // 2) Drop dev_b -> 400 DEVICE_ROSTER_INVALID.
    let s3_drop = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: rev_ts + 10,
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s3_drop)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // 3) Mutate dev_b.revoked_at -> 400 DEVICE_ROSTER_INVALID.
    let s3_mut = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: rev_ts + 10,
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_b.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts + 1)),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s3_mut)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // 4) Downgrade dev_a PQ -> X25519 -> 400 DEVICE_ROSTER_INVALID.
    let mut dev_a_down = dev_a.to_roster_entry(RosterDeviceStatus::Active, None);
    dev_a_down.kem_algorithm = RosterKemAlgorithm::X25519;
    dev_a_down.public_key_mlkem.clear();
    let s3_down = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 3,
            prev_hash: h2,
            issued_at: rev_ts + 10,
            entries: vec![
                dev_a_down,
                dev_b.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s3_down)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");
}

#[tokio::test]
async fn t2_f10_roster_rejects_missing_root_identity_and_bad_rsk_or_wrong_generation() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f10e@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f10e", true).await;
    let rsk_a = gen_ed25519();
    let rsk_wrong = gen_ed25519();

    // Before root identity -> 404 ROOT_IDENTITY_NOT_FOUND.
    let s1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s1)),
    )
    .await;
    assert_eq!(st, 404);
    assert_error_code(&resp, "ROOT_IDENTITY_NOT_FOUND");

    // Bootstrap root now.
    let (_s1, h1, _) = register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    // Wrong RSK signing seq=2 -> 400 DEVICE_ROSTER_INVALID.
    let bad_sig = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_wrong,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&bad_sig)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // Wrong root_generation=2 -> 409 ROSTER_SEQUENCE_CONFLICT.
    let bad_gen = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&bad_gen)),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "ROSTER_SEQUENCE_CONFLICT");
}

// ===========================================================================
// TIER 2 — F11: POST /v1/identity/root/reset Adversarial & Boundary (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t2_f11_root_reset_rejects_non_admin_caller_with_403() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f11a@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f11a", true).await;
    let rsk1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk1).await;

    let rsk2 = gen_ed25519();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 403);
    assert_error_code(&resp, "ADMIN_REQUIRED");
}

#[tokio::test]
async fn t2_f11_root_reset_rejects_missing_account_or_unbootstrapped_root() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_t2f11b@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_t2f11b", true).await;
    let bob = provision_actor(&server, "bob_t2f11b@veil.test", "Bob!Pass18499", false).await;
    let new_rpk = BASE64_STANDARD.encode(gen_ed25519().verifying_key().unwrap().as_bytes());

    let (st1, r1) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": "usr_does_not_exist",
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": new_rpk,
        })),
    )
    .await;
    assert_eq!(st1, 404);
    assert_error_code(&r1, "NOT_FOUND");

    let (st2, r2) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": bob.user_id,
            "signature_algorithm": "ed25519",
            "new_root_public_key_b64": new_rpk,
        })),
    )
    .await;
    assert_eq!(st2, 404);
    assert_error_code(&r2, "ROOT_IDENTITY_NOT_FOUND");
}

#[tokio::test]
async fn t2_f11_root_reset_rejects_invalid_or_small_order_new_root_pk() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_t2f11c@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_t2f11c", true).await;
    let alice = provision_actor(&server, "alice_t2f11c@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f11c", true).await;
    let rsk1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk1).await;

    let bad_payloads = vec![
        json!({ "user_id": alice.user_id, "new_root_public_key_b64": "!!!not-base64!!!" }),
        json!({ "user_id": alice.user_id, "new_root_public_key_b64": BASE64_STANDARD.encode([0x11u8; 31]) }),
        json!({ "user_id": alice.user_id, "new_root_public_key_b64": BASE64_STANDARD.encode(BAD_ED25519_PUBLIC_KEYS[1]) }),
        json!({
            "user_id": alice.user_id,
            "signature_algorithm": "ed25519-mldsa65",
            "new_root_public_key_b64": BASE64_STANDARD.encode(gen_ed25519().verifying_key().unwrap().as_bytes()),
            "new_pq_signing_pk_b64": BASE64_STANDARD.encode(vec![0xaa; 1_952]),
        }),
    ];
    for payload in bad_payloads {
        let (st, resp) = send_dpop_json(
            &server,
            Method::POST,
            "/v1/identity/root/reset",
            &admin,
            Some(&admin_dev),
            Some(&payload),
        )
        .await;
        assert_eq!(st, 400, "expected 400 for {payload}: {resp}");
        assert_error_code(&resp, "INVALID_PUBLIC_KEY");
    }

    // Gen 1 device and session MUST remain completely untouched.
    let (st_ok, list) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st_ok, 200);
    assert_eq!(list["root_identity"]["root_generation"], 1);
}

#[tokio::test]
async fn t2_f11_root_reset_old_rsk_cannot_sign_gen2_roster() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_t2f11d@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_t2f11d", true).await;
    let alice = provision_actor(&server, "alice_t2f11d@veil.test", "Alice!Pass184", false).await;
    let dev1 = enroll_v3_device(&server, &alice, "dev_t2f11d_1", true).await;
    let rsk1 = gen_ed25519();
    let (_s1, h1, _) = register_root_with_devices(&server, &alice, &dev1, &[&dev1], &rsk1).await;

    let rsk2 = gen_ed25519();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200);

    let alice_g2 = login_additional_session(&server, &alice).await;
    let dev2 = enroll_v3_device(&server, &alice_g2, "dev_t2f11d_2", true).await;

    // Old RSK1 signing gen=2 seq=1 -> 400 DEVICE_ROSTER_INVALID.
    let forged_g2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev2.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk1,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice_g2,
        Some(&dev2),
        Some(&roster_statement_to_json(&forged_g2)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // Old RSK1 trying to append gen=1 seq=2 -> 409 ROSTER_SEQUENCE_CONFLICT.
    let forged_g1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev1.to_roster_entry(
                    RosterDeviceStatus::Revoked,
                    Some(server.clock.now().timestamp()),
                ),
                dev2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk1,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice_g2,
        Some(&dev2),
        Some(&roster_statement_to_json(&forged_g1)),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "ROSTER_SEQUENCE_CONFLICT");
}

#[tokio::test]
async fn t2_f11_root_reset_requires_step_up_and_dpop_when_enforced() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: false,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;
    let admin = provision_actor(&server, "admin_t2f11e@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_t2f11e", true).await;
    let alice = provision_actor(&server, "alice_t2f11e@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f11e", true).await;
    let rsk1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk1).await;

    let body = json!({
        "user_id": alice.user_id,
        "new_root_public_key_b64": BASE64_STANDARD.encode(gen_ed25519().verifying_key().unwrap().as_bytes()),
    });

    let (st1, r1) = send_request_opts(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        Some(&admin),
        false,
        Some(&admin_dev),
        Some(&body),
    )
    .await;
    assert_eq!(st1, 403);
    assert_error_code(&r1, "TOTP_STEP_UP_REQUIRED");

    let (st2, r2) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        None,
        Some(&body),
    )
    .await;
    assert_eq!(st2, 401);
    assert_error_code(&r2, "DPOP_PROOF_MISSING");
}

// ===========================================================================
// TIER 2 — F15: PendingApproval & Device Query Adversarial Checks (5 Tests)
// ===========================================================================

#[tokio::test]
async fn t2_f15_pending_approval_device_rejected_with_403_dpop_device_revoked_on_all_other_routes()
{
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: false,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_t2f15a@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f15a_a", true).await;
    let rsk_a = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let ws = "ws_t2f15a";
    post_genesis_authority(&server, ws, &alice, &dev_a, &rsk_a, &[], 1).await;

    let fresh = login_additional_session(&server, &alice).await;
    let dev_p = enroll_v3_device(&server, &fresh, "dev_t2f15a_p", true).await;
    assert_eq!(dev_p.status, "pending_approval");

    let routes: Vec<(Method, String, Option<Value>)> = vec![
        (
            Method::GET,
            format!(
                "/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws}&device_id={}",
                dev_p.device_id
            ),
            None,
        ),
        (
            Method::POST,
            "/v1/keys/rotate".to_owned(),
            Some(json!({
                "workspace_id": ws,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": "b",
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": dev_p.device_id,
                "envelopes": [],
            })),
        ),
        (
            Method::POST,
            format!("/v1/devices/{}/revoke", dev_a.device_id),
            None,
        ),
        (
            Method::POST,
            format!("/v1/workspaces/{ws}/authority"),
            Some(json!({})),
        ),
        (
            Method::POST,
            format!("/v1/workspaces/{ws}/wkek-commitment"),
            Some(json!({})),
        ),
        (
            Method::GET,
            format!(
                "/v1/users/{}/devices/public-keys?device_id={}",
                alice.user_id, dev_p.device_id
            ),
            None,
        ),
        (
            Method::POST,
            "/v1/identity/root".to_owned(),
            Some(json!({})),
        ),
    ];

    for (method, path, body) in routes {
        let (st, resp) = send_dpop_json(
            &server,
            method.clone(),
            &path,
            &fresh,
            Some(&dev_p),
            body.as_ref(),
        )
        .await;
        assert_eq!(
            st, 403,
            "pending device MUST get 403 on {method} {path}, got {st}: {resp}"
        );
        assert_error_code(&resp, "DPOP_DEVICE_REVOKED");
    }

    // Also POST /v1/auth/refresh with pending_approval DPoP headers (access=b"", step_up=b"") -> 403 DPOP_DEVICE_REVOKED.
    let refresh_body = json!({ "refresh_token": fresh.refresh_token });
    let refresh_bytes = serde_json::to_vec(&refresh_body).unwrap();
    let (dev_hdr, dpop_hdr) = sign_dpop_headers(
        "POST",
        "/v1/auth/refresh",
        &dev_p.device_id,
        &dev_p.dsk,
        b"",
        b"",
        &refresh_bytes,
        server.clock.now().timestamp(),
    );
    let resp = server
        .client
        .post(format!("{}/v1/auth/refresh", server.base_url))
        .header(DEVICE_ID_HEADER, dev_hdr)
        .header(DPOP_HEADER, dpop_hdr)
        .header("content-type", "application/json")
        .body(refresh_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    let rjson: Value = resp.json().await.unwrap();
    assert_error_code(&rjson, "DPOP_DEVICE_REVOKED");
}

#[tokio::test]
async fn t2_f15_pending_approval_device_cannot_receive_manifest_or_file_envelopes() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f15b@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f15b_a", true).await;
    let rsk_a = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let fresh = login_additional_session(&server, &alice).await;
    let dev_p = enroll_v3_device(&server, &fresh, "dev_t2f15b_p", true).await;
    assert_eq!(dev_p.status, "pending_approval");

    let ws = "ws_t2f15b";
    let (_a, ah1) = post_genesis_authority(&server, ws, &alice, &dev_a, &rsk_a, &[], 1).await;
    let wkek = gen_secret_32();

    // Manifest create targeting pending device -> 409 DEVICE_KEY_REVOKED.
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_f15b_bad",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek, &dev_p, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
        })),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "DEVICE_KEY_REVOKED");

    // Create valid manifest for dev_a only, then attempt /share to pending dev_p -> 409 DEVICE_KEY_REVOKED.
    let comm1 = build_signed_commitment(
        &wkek,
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
            "current_blob_id": "blob_f15b_ok",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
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
            "envelopes": [build_wrapped_envelope_json(&wkek, &dev_p, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
        })),
    )
    .await;
    assert_eq!(st, 409);
    assert_error_code(&resp, "DEVICE_KEY_REVOKED");
}

#[tokio::test]
async fn t2_f15_pending_approval_device_excluded_from_strict_pq_and_roster_rotation_requirements() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f15c@veil.test", "Alice!Pass184", false).await;
    let dev_pq = enroll_v3_device(&server, &alice, "dev_t2f15c_pq", true).await;
    let rsk_a = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_pq, &[&dev_pq], &rsk_a).await;

    // Enroll a pending classical device.
    let fresh = login_additional_session(&server, &alice).await;
    let dev_cl_pending = enroll_v3_device(&server, &fresh, "dev_t2f15c_cl_p", false).await;
    assert_eq!(dev_cl_pending.status, "pending_approval");

    let ws = "ws_t2f15c";
    let (_a, ah1) = post_genesis_authority(&server, ws, &alice, &dev_pq, &rsk_a, &[], 1).await;
    let wkek1 = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_pq],
        &alice.user_id,
        1,
        1,
        Some(&dev_pq.device_id),
        &dev_pq.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_pq),
        Some(&json!({
            "current_blob_id": "blob_f15c_v1",
            "key_version": 1,
            "device_id": dev_pq.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_pq, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Rotate with require_pq=true covering ONLY active dev_pq -> MUST succeed 200 OK!
    let wkek2 = gen_secret_32();
    let comm2 = build_signed_commitment(
        &wkek2,
        ws,
        2,
        ch1,
        1,
        ah1,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_pq],
        &alice.user_id,
        1,
        1,
        Some(&dev_pq.device_id),
        &dev_pq.dsk,
        server.clock.now().timestamp(),
    );
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_pq),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_f15c_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "require_pq": true,
            "device_id": dev_pq.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek2, &dev_pq, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm2),
        })),
    )
    .await;
    assert_eq!(
        st, 200,
        "pending classical device should not block strict-PQ rotate: {resp}"
    );
}

#[tokio::test]
async fn t2_f15_get_devices_invalid_since_roster_seq_query_rejected() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t2f15d@veil.test", "Alice!Pass184", false).await;

    for bad_q in [
        "/v1/devices?since_roster_seq=abc",
        "/v1/devices?since_roster_seq=-1",
    ] {
        let (st, _) =
            send_request_opts(&server, Method::GET, bad_q, Some(&alice), false, None, None).await;
        assert_eq!(st, 400, "expected 400 for {bad_q}");
    }
}

#[tokio::test]
async fn t2_f15_pending_approval_device_rejected_by_abac_and_role_management_checks() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: false,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_t2f15e@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t2f15e@veil.test", "Bob!Pass18499", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t2f15e_a", true).await;
    let rsk_a = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let ws = "ws_t2f15e";
    post_genesis_authority(&server, ws, &alice, &dev_a, &rsk_a, &[], 1).await;

    let fresh = login_additional_session(&server, &alice).await;
    let dev_p = enroll_v3_device(&server, &fresh, "dev_t2f15e_p", true).await;
    assert_eq!(dev_p.status, "pending_approval");

    // Attempt resource-scoped role assignment via pending device -> 403 DPOP_DEVICE_REVOKED.
    let (st1, r1) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/policies/{ws}/roles"),
        &fresh,
        Some(&dev_p),
        Some(&json!({
            "user_id": bob.user_id,
            "role": "viewer",
            "resource_id": "res_doc_15e",
        })),
    )
    .await;
    assert_eq!(st1, 403);
    assert_error_code(&r1, "DPOP_DEVICE_REVOKED");

    // Attempt GET /v1/policies/{ws}/roles with pending device DPoP -> 403 DPOP_DEVICE_REVOKED.
    let (st2, r2) = send_dpop_json(
        &server,
        Method::GET,
        &format!("/v1/policies/{ws}/roles"),
        &fresh,
        Some(&dev_p),
        None,
    )
    .await;
    assert_eq!(st2, 403);
    assert_error_code(&r2, "DPOP_DEVICE_REVOKED");
}

// ===========================================================================
// TIER 3 — Pairwise Cross-Feature E2E Tests (10 Tests)
// ===========================================================================

#[test]
fn t3_01_f1_f5_ephemeral_rsk_identity_root_scope_and_purge() {
    let registry = PurgeRegistry::new();
    let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let rpk = rsk.verifying_key().unwrap();
    assert!(format!("{rsk:?}").contains("REDACTED"));

    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let (dev_b, dev_b_kp, _) =
        make_pq_roster_entry("dev_b", RosterDeviceStatus::Active, 1_770_000_010, None);

    // Register RSK in PurgeRegistry and sign genesis statement [1, 1].
    let handle = registry.register_secret(rsk);
    let s1 = handle
        .with_lock(|k| {
            sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: "usr_t301".to_owned(),
                    root_generation: 1,
                    roster_seq: 1,
                    prev_hash: [0u8; 32],
                    issued_at: 1_770_000_005,
                    entries: vec![dev_a.clone()],
                },
                k,
            )
        })
        .unwrap();
    let h1 = verify_device_roster_transition(None, &s1).unwrap();

    // Wrap RSK seed to Device B under EnvelopeScope::IdentityRoot.
    let aad = b"usr_t301:rsk-transfer:v1";
    let env = handle
        .with_lock(|k| {
            let mut opts = WrapOptions::new_hybrid(aad).with_lock_policy(MemoryLockPolicy::NoLock);
            opts.scope = EnvelopeScope::IdentityRoot;
            wrap_key_hybrid_with_options(k.seed_buffer(), dev_b_kp.public_key(), opts)
        })
        .unwrap();
    assert_eq!(env.scope, EnvelopeScope::IdentityRoot);

    // Cross-scope confusion fails closed.
    for wrong in [EnvelopeScope::Workspace, EnvelopeScope::File] {
        let mut mutated = env.clone();
        mutated.scope = wrong;
        assert!(matches!(
            unwrap_key_hybrid(&mutated, &dev_b_kp, aad),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    // Device B unwraps RSK seed, recovers identical RPK, and signs [1, 2].
    let recovered_seed = unwrap_key_hybrid(&env, &dev_b_kp, aad).unwrap();
    let recovered_rsk = Ed25519SigningKey::from_secret_buffer(recovered_seed).unwrap();
    assert_eq!(
        recovered_rsk.verifying_key().unwrap().as_bytes(),
        rpk.as_bytes()
    );
    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_t301".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: 1_770_000_015,
            entries: vec![dev_a, dev_b],
        },
        &recovered_rsk,
    )
    .unwrap();
    assert!(verify_device_roster_transition(Some(&s1), &s2).is_ok());

    // Purge original RSK via PurgeRegistry and verify fail-closed.
    registry.on_file_close();
    assert!(matches!(
        handle.with_lock(|k| k.sign(b"after-purge")),
        Err(CryptoError::SecretPurged)
    ));
}

#[test]
fn t3_02_f1_f4_pairing_digest_sas_and_single_bit_mitm() {
    let rsk = gen_ed25519();
    let rpk = rsk.verifying_key().unwrap();

    // Identity SAS 8x4 RFC 4648 Base32 check + Phase-2 fail-closed.
    let id_sas =
        compute_identity_sas("usr_t302", SigningAlgorithm::Ed25519, rpk.as_bytes()).unwrap();
    assert_eq!(id_sas.len(), 39);
    assert!(matches!(
        compute_identity_sas("usr_t302", SigningAlgorithm::Ed25519MlDsa65, rpk.as_bytes()),
        Err(CryptoError::UnsupportedFormat(_))
    ));

    // Both PQ and classical pairing digests/SAS.
    let (pq_entry, _, _) =
        make_pq_roster_entry("dev_pq", RosterDeviceStatus::Active, 1_770_000_001, None);
    let (cl_entry, _, _) =
        make_classical_roster_entry("dev_cl", RosterDeviceStatus::Active, 1_770_000_002, None);

    for entry in [&pq_entry, &cl_entry] {
        let dpk = entry.device_verifying_key().unwrap();
        let digest = compute_device_pairing_digest(
            "usr_t302",
            &entry.device_id,
            entry.kem_algorithm,
            &entry.public_key_x25519,
            &entry.public_key_mlkem,
            &dpk,
        )
        .unwrap();
        let sas = compute_device_pairing_sas(
            "usr_t302",
            &entry.device_id,
            entry.kem_algorithm,
            &entry.public_key_x25519,
            &entry.public_key_mlkem,
            &dpk,
        )
        .unwrap();
        assert_eq!(sas.len(), 39);
        assert!(verify_device_pairing_sas(&sas, &digest));

        // MITM mutates 1 bit in X25519 key -> pairing check rejects BEFORE signing roster!
        let mut mitm_x = entry.public_key_x25519;
        mitm_x[31] ^= 0x01;
        let mitm_digest = compute_device_pairing_digest(
            "usr_t302",
            &entry.device_id,
            entry.kem_algorithm,
            &mitm_x,
            &entry.public_key_mlkem,
            &dpk,
        )
        .unwrap();
        assert!(!verify_device_pairing_digest(&digest, &mitm_digest));
        assert!(!verify_device_pairing_sas(&sas, &mitm_digest));
    }

    // Only verified entries get signed into DeviceRosterStatement.
    let mut entries = vec![cl_entry, pq_entry];
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_t302".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_010,
            entries,
        },
        &rsk,
    )
    .unwrap();
    assert!(verify_device_roster_statement(&stmt).is_ok());
}

#[test]
fn t3_03_f2_f3_genesis_wk_version_mid_migration_chain() {
    let rsk_owner = gen_ed25519();
    let rsk_admin = gen_ed25519();
    let rsk_editor = gen_ed25519();
    let pk_o = rsk_owner.verifying_key().unwrap().as_bytes().to_vec();
    let pk_a = rsk_admin.verifying_key().unwrap().as_bytes().to_vec();
    let pk_e = rsk_editor.verifying_key().unwrap().as_bytes().to_vec();

    // CC-01: genesis_wk_version = 5 preserved across authority_seq 1 -> 2 -> 3 BEFORE first WKEK commitment.
    let a1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_cc01".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 5,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_owner".to_owned(),
            issued_at: 1_770_000_001,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_owner".to_owned(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: pk_o.clone(),
            }],
        },
        &rsk_owner,
    )
    .unwrap();
    let h1 = hash_workspace_authority_statement(&a1).unwrap();

    let a2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_cc01".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 5,
            prev_hash: h1,
            signer_user_id: "usr_owner".to_owned(),
            issued_at: 1_770_000_002,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_admin".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_a.clone(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_owner".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_o.clone(),
                },
            ],
        },
        &rsk_owner,
    )
    .unwrap();
    let h2 = hash_workspace_authority_statement(&a2).unwrap();

    let a3 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_cc01".to_owned(),
            authority_seq: 3,
            genesis_wk_version: 5,
            prev_hash: h2,
            signer_user_id: "usr_admin".to_owned(),
            issued_at: 1_770_000_003,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_admin".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: pk_a,
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_editor".to_owned(),
                    role: WorkspaceAuthorityRole::Editor,
                    member_root_pk: pk_e,
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_owner".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: pk_o,
                },
            ],
        },
        &rsk_admin,
    )
    .unwrap();
    let h3 = verify_workspace_authority_chain(&[a1, a2, a3.clone()]).unwrap();

    // Genesis WkekEpochCommitment at wk_version=5 referencing authority_seq=3 with prev=[0;32].
    let (rec_o, dsk_o) = make_pq_recipient("usr_owner", "dev_o");
    let rec_hash = compute_recipient_devices_hash(&[rec_o]).unwrap();
    let wkek5 = gen_secret_32();
    let kc5 = compute_wkek_key_commitment(
        &wkek5,
        "ws_cc01",
        5,
        &[0u8; 32],
        3,
        &h3,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();
    let c5 = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_cc01".to_owned(),
            wk_version: 5,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 3,
            authority_statement_hash: h3,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: kc5,
            issued_at: 1_770_000_010,
            signer_user_id: "usr_owner".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_o".to_owned()),
        },
        &dsk_o,
    )
    .unwrap();
    let ch5 = verify_wkek_epoch_commitment_transition(
        a3.genesis_wk_version,
        None,
        &c5,
        &dsk_o.verifying_key().unwrap(),
    )
    .unwrap();

    // Chained v6 with prev_commitment_hash = ch5 succeeds.
    let wkek6 = gen_secret_32();
    let kc6 = compute_wkek_key_commitment(
        &wkek6,
        "ws_cc01",
        6,
        &ch5,
        3,
        &h3,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();
    let c6 = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_cc01".to_owned(),
            wk_version: 6,
            prev_commitment_hash: ch5,
            authority_seq: 3,
            authority_statement_hash: h3,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: kc6,
            issued_at: 1_770_000_020,
            signer_user_id: "usr_owner".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_o".to_owned()),
        },
        &dsk_o,
    )
    .unwrap();
    assert!(
        verify_wkek_epoch_commitment_transition(5, Some(&c5), &c6, &dsk_o.verifying_key().unwrap())
            .is_ok()
    );

    // Negative: v4 with prev=[0;32] fails against genesis_wk_version=5; v6 with prev=[0;32] fails.
    let c4_bad = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_cc01".to_owned(),
            wk_version: 4,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 3,
            authority_statement_hash: h3,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: [0x11; 32],
            issued_at: 1_770_000_010,
            signer_user_id: "usr_owner".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_o".to_owned()),
        },
        &dsk_o,
    )
    .unwrap();
    assert!(
        verify_wkek_epoch_commitment_transition(5, None, &c4_bad, &dsk_o.verifying_key().unwrap())
            .is_err()
    );

    let c6_zero_prev = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_cc01".to_owned(),
            wk_version: 6,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 3,
            authority_statement_hash: h3,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rec_hash,
            wkek_key_commitment: [0x22; 32],
            issued_at: 1_770_000_020,
            signer_user_id: "usr_owner".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_o".to_owned()),
        },
        &dsk_o,
    )
    .unwrap();
    assert!(
        verify_wkek_epoch_commitment_transition(
            5,
            Some(&c5),
            &c6_zero_prev,
            &dsk_o.verifying_key().unwrap()
        )
        .is_err()
    );
}

#[test]
fn t3_04_f3_f5_hkdf_salt_no_nul_and_recipient_utf8_order() {
    let raw_wkek = [0xab; 32];
    let wkek = SecretBuffer::with_policy(raw_wkek, MemoryLockPolicy::BestEffort).unwrap();

    // CC-09: raw UTF-8 byte order ("dev_B" 0x42 < "dev_a" 0x61).
    let (dev_upper, _) = make_pq_recipient("usr_alice", "dev_B");
    let (dev_lower, _) = make_pq_recipient("usr_alice", "dev_a");
    let rec_hash = compute_recipient_devices_hash(&[dev_upper.clone(), dev_lower.clone()]).unwrap();
    assert!(compute_recipient_devices_hash(&[dev_lower, dev_upper]).is_err());

    let prev = [0x01; 32];
    let auth = [0x02; 32];
    let actual = compute_wkek_key_commitment(
        &wkek,
        "ws_t304",
        2,
        &prev,
        3,
        &auth,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rec_hash,
    )
    .unwrap();

    let mut info = Vec::new();
    info.extend_from_slice(b"veil-v1-wkek-commitment-info\0");
    info.extend_from_slice(&("ws_t304".len() as u64).to_be_bytes());
    info.extend_from_slice(b"ws_t304");
    info.extend_from_slice(&2u32.to_be_bytes());
    info.extend_from_slice(&prev);
    info.extend_from_slice(&3u64.to_be_bytes());
    info.extend_from_slice(&auth);
    info.push(WkekWrapPosture::StrictPqHybrid.wire_id());
    info.push(1u8); // CipherSuite::Aes256Gcm wire ID
    info.extend_from_slice(&rec_hash);

    // CC-10: exact 28-byte salt constant (NO trailing NUL) + independent RFC 5869 HKDF match.
    // Note: in HMAC-SHA256 (64-byte block), keys <= 64B are zero-padded, so verify exact constant
    // length == 28 without NUL AND mismatch against a different non-zero-padded salt.
    assert_eq!(WKEK_KEY_COMMITMENT_SALT, b"veil-v1-wkek-commitment-salt");
    assert_eq!(WKEK_KEY_COMMITMENT_SALT.len(), 28);
    let hk_exact = Hkdf::<Sha256>::new(Some(b"veil-v1-wkek-commitment-salt"), &raw_wkek);
    let mut out_exact = [0u8; 32];
    hk_exact.expand(&info, &mut out_exact).unwrap();
    assert_eq!(actual, out_exact);

    let hk_wrong_salt = Hkdf::<Sha256>::new(Some(b"veil-v1-wkek-commitment-salt!"), &raw_wkek);
    let mut out_wrong_salt = [0u8; 32];
    hk_wrong_salt.expand(&info, &mut out_wrong_salt).unwrap();
    assert_ne!(actual, out_wrong_salt);

    let mut flipped = actual;
    flipped[0] ^= 0x01;
    assert!(
        verify_wkek_key_commitment(
            &wkek,
            "ws_t304",
            2,
            &prev,
            3,
            &auth,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
            &flipped,
        )
        .is_err()
    );
}

#[test]
fn t3_05_f1_f2_f3_non_canonical_ed25519_and_phase2_sig_alg() {
    let rsk = gen_ed25519();
    let (dev_a, _, _) =
        make_pq_roster_entry("dev_a", RosterDeviceStatus::Active, 1_770_000_001, None);
    let r_stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_cc06".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_770_000_005,
            entries: vec![dev_a],
        },
        &rsk,
    )
    .unwrap();
    let a_stmt = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_cc06".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_cc06".to_owned(),
            issued_at: 1_770_000_005,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_cc06".to_owned(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk.verifying_key().unwrap().as_bytes().to_vec(),
            }],
        },
        &rsk,
    )
    .unwrap();
    let c_stmt = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_cc06".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: hash_workspace_authority_statement(&a_stmt).unwrap(),
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: [0x11; 32],
            wkek_key_commitment: [0x22; 32],
            issued_at: 1_770_000_005,
            signer_user_id: "usr_cc06".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 0,
            signer_device_id: None,
        },
        &rsk,
    )
    .unwrap();

    // (a) + (b) Small-order torsion & non-canonical y >= 2^255-19 keys rejected across all 3.
    for bad_pk in BAD_ED25519_PUBLIC_KEYS {
        assert!(Ed25519VerifyingKey::try_from_bytes(bad_pk).is_err());

        let mut r_bad = r_stmt.clone();
        r_bad.root_pk = bad_pk.to_vec();
        assert!(verify_device_roster_statement(&r_bad).is_err());

        let mut a_bad = a_stmt.clone();
        a_bad.signer_root_pk = bad_pk.to_vec();
        a_bad.members[0].member_root_pk = bad_pk.to_vec();
        assert!(verify_workspace_authority_statement(&a_bad).is_err());
    }

    // (c) Malleable S' = S + L rejected across all 3.
    let mut r_mall = r_stmt.clone();
    r_mall.signature = make_malleable_signature(&r_stmt.signature);
    assert!(verify_device_roster_statement(&r_mall).is_err());

    let mut a_mall = a_stmt.clone();
    a_mall.signature = make_malleable_signature(&a_stmt.signature);
    assert!(verify_workspace_authority_statement(&a_mall).is_err());

    let mut c_mall = c_stmt.clone();
    c_mall.signature = make_malleable_signature(&c_stmt.signature);
    assert!(verify_wkek_epoch_commitment(&c_mall, &rsk.verifying_key().unwrap()).is_err());

    // (d) Phase-2 sig_alg=2 & invalid wire IDs 0, 99 rejected across all 3.
    assert!(SigningAlgorithm::from_wire_id(0).is_err());
    assert!(SigningAlgorithm::from_wire_id(99).is_err());
    let mut r_p2 = r_stmt;
    r_p2.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    r_p2.pq_signature = Some(vec![0xaa; 3_309]);
    assert!(verify_device_roster_statement(&r_p2).is_err());

    let mut a_p2 = a_stmt;
    a_p2.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    a_p2.pq_signature = Some(vec![0xaa; 3_309]);
    assert!(verify_workspace_authority_statement(&a_p2).is_err());

    let mut c_p2 = c_stmt.clone();
    c_p2.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
    c_p2.pq_signature = Some(vec![0xaa; 3_309]);
    assert!(verify_wkek_epoch_commitment(&c_p2, &rsk.verifying_key().unwrap()).is_err());

    // (e) CC-11 invalid (signer_roster_seq, signer_device_id) pairings rejected.
    let mut c_bad1 = c_stmt.clone();
    c_bad1.signer_roster_seq = 0;
    c_bad1.signer_device_id = Some("dev_a".to_owned());
    assert!(encode_wkek_epoch_commitment_transcript(&c_bad1).is_err());

    let mut c_bad2 = c_stmt.clone();
    c_bad2.signer_roster_seq = 1;
    c_bad2.signer_device_id = None;
    assert!(encode_wkek_epoch_commitment_transcript(&c_bad2).is_err());

    let mut c_bad3 = c_stmt;
    c_bad3.signer_roster_seq = 1;
    c_bad3.signer_device_id = Some(String::new());
    assert!(encode_wkek_epoch_commitment_transcript(&c_bad3).is_err());
}

#[tokio::test]
async fn t3_08_f8_f15_signed_rosters_flag_and_pending_enroll_matrix() {
    // 2x2 matrix: VEIL_REQUIRE_SIGNED_ROSTERS in {false, true} x has_root in {false, true}.
    for require_signed_rosters in [false, true] {
        let server = Story184TestServer::spawn(ServerOpts {
            require_signed_rosters,
            require_device_pop: false,
            require_pq_hybrid_kem: false,
        })
        .await;
        let admin = provision_actor(&server, "admin_t308@veil.test", "Admin!Pass184", true).await;
        let alice = provision_actor(&server, "alice_t308@veil.test", "Alice!Pass184", false).await;
        let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_t308", true).await;

        // Before root identity: v3 enroll is always "active".
        let dev1 = enroll_v3_device(&server, &alice, "dev_a1_t308", true).await;
        assert_eq!(dev1.status, "active");

        // Legacy workspace role route: 201 when flag=false, 409 SIGNED_AUTHORITY_REQUIRED when flag=true.
        let (st_role, role_resp) = send_dpop_json(
            &server,
            Method::POST,
            "/v1/policies/ws_t308_unbootstrapped/roles",
            &admin,
            Some(&admin_dev),
            Some(&json!({ "user_id": alice.user_id, "role": "owner" })),
        )
        .await;
        if require_signed_rosters {
            assert_eq!(st_role, 409);
            assert_error_code(&role_resp, "SIGNED_AUTHORITY_REQUIRED");
        } else {
            assert_eq!(st_role, 201);
        }

        // After root identity: subsequent enroll is ALWAYS pending_approval regardless of flag.
        let rsk_a = gen_ed25519();
        register_root_with_devices(&server, &alice, &dev1, &[&dev1], &rsk_a).await;
        let fresh = login_additional_session(&server, &alice).await;
        let dev2 = enroll_v3_device(&server, &fresh, "dev_a2_t308", true).await;
        assert_eq!(dev2.status, "pending_approval");
    }
}

#[tokio::test]
async fn t3_10_f9_f10_f15_root_enroll_pending_reject_then_approve_delta() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: false,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;
    let alice = provision_actor(&server, "alice_t310@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t310_a", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) = register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    // Enroll pending dev_b on unbound fresh session.
    let fresh = login_additional_session(&server, &alice).await;
    let dev_b = enroll_v3_device(&server, &fresh, "dev_t310_b", true).await;
    assert_eq!(dev_b.status, "pending_approval");

    // Pending dev_b rejected on DPoP route with 403 DPOP_DEVICE_REVOKED.
    let (st, resp) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id={}",
            alice.user_id, dev_b.device_id
        ),
        &fresh,
        Some(&dev_b),
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_error_code(&resp, "DPOP_DEVICE_REVOKED");

    // Active dev_a approves dev_b in seq=2.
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
    let h2 = hash_device_roster_statement(&s2).unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a),
        Some(&roster_statement_to_json(&s2)),
    )
    .await;
    assert_eq!(st, 201, "approve failed: {resp}");
    assert_eq!(resp["activated_device_ids"], json!(["dev_t310_b"]));

    // dev_b now succeeds on DPoP route and delta query since_roster_seq=1 returns seq=2.
    let (st, pk_resp) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id={}&since_roster_seq=1",
            alice.user_id, dev_b.device_id
        ),
        &fresh,
        Some(&dev_b),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pk_resp["devices"].as_array().unwrap().len(), 2);
    let delta = pk_resp["roster_statements"].as_array().unwrap();
    assert_eq!(delta.len(), 1);
    assert_eq!(delta[0]["roster_seq"], 2);
    assert_eq!(delta[0]["statement_hash_hex"], hex::encode(h2));
}

#[tokio::test]
async fn t3_11_f10_f7_failed_recovery_keeps_session_unbound_then_atomic_condition_b() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t311@veil.test", "Alice!Pass184", false).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t311_a", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) = register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;

    let ws = "ws_t311";
    let (_a, ah1) = post_genesis_authority(&server, ws, &alice, &dev_a, &rsk_a, &[], 1).await;
    let wkek = gen_secret_32();
    let comm1 = build_signed_commitment(
        &wkek,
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
            "current_blob_id": "blob_t311",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Recovery session enrolls dev_rec (pending_approval).
    let rec_sess = login_additional_session(&server, &alice).await;
    let dev_rec = enroll_v3_device(&server, &rec_sess, "dev_t311_rec", true).await;
    assert_eq!(dev_rec.status, "pending_approval");

    // Failed attempt #1 (forgot to revoke dev_a) -> 403 DPOP_DEVICE_REVOKED, session stays unbound!
    let bad_s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_rec.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &rec_sess,
        Some(&dev_rec),
        Some(&roster_statement_to_json(&bad_s2)),
    )
    .await;
    assert_eq!(st, 403);
    assert_error_code(&resp, "DPOP_DEVICE_REVOKED");

    // Same session immediately retries with Condition (b) (revoking dev_a + activating dev_rec) -> 201!
    let rev_ts = server.clock.now().timestamp();
    let ok_s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: rev_ts,
            entries: vec![
                dev_a.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
                dev_rec.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &rec_sess,
        Some(&dev_rec),
        Some(&roster_statement_to_json(&ok_s2)),
    )
    .await;
    assert_eq!(st, 201, "atomic condition (b) failed: {resp}");
    assert_eq!(resp["revoked_device_ids"], json!(["dev_t311_a"]));
    assert_eq!(resp["activated_device_ids"], json!(["dev_t311_rec"]));
    assert_eq!(resp["affected_stale_workspace_ids"], json!([ws]));
    assert_eq!(resp["session_bound_device_id"], "dev_t311_rec");
}

#[tokio::test]
async fn t3_12_f11_f10_root_reset_to_gen2_condition_a_and_gen1_preservation() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let admin = provision_actor(&server, "admin_t312@veil.test", "Admin!Pass184", true).await;
    let admin_dev = enroll_v3_device(&server, &admin, "dev_adm_t312", true).await;

    let alice = provision_actor(&server, "alice_t312@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t312@veil.test", "Bob!Pass18499", false).await;
    let dev_a1 = enroll_v3_device(&server, &alice, "dev_t312_a1", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_t312_b1", true).await;
    let rsk_a1 = gen_ed25519();
    let rsk_b = gen_ed25519();
    let (_s1, h_g1, _) =
        register_root_with_devices(&server, &alice, &dev_a1, &[&dev_a1], &rsk_a1).await;
    register_root_with_devices(&server, &bob, &dev_b1, &[&dev_b1], &rsk_b).await;

    let ws = "ws_t312";
    post_genesis_authority(
        &server,
        ws,
        &alice,
        &dev_a1,
        &rsk_a1,
        &[(&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b)],
        1,
    )
    .await;

    // Reset Alice -> gen=2.
    let rsk_a2 = gen_ed25519();
    let (st, reset_resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/root/reset",
        &admin,
        Some(&admin_dev),
        Some(&json!({
            "user_id": alice.user_id,
            "new_root_public_key_b64": BASE64_STANDARD.encode(rsk_a2.verifying_key().unwrap().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(reset_resp["root_identity"]["root_generation"], 2);

    // Alice enrolls dev_a2 (pending) and activates via condition (a).
    let alice_g2 = login_additional_session(&server, &alice).await;
    let dev_a2 = enroll_v3_device(&server, &alice_g2, "dev_t312_a2", true).await;
    assert_eq!(dev_a2.status, "pending_approval");
    let s_g2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 2,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: server.clock.now().timestamp(),
            entries: vec![dev_a2.to_roster_entry(RosterDeviceStatus::Active, None)],
        },
        &rsk_a2,
    )
    .unwrap();
    let h_g2 = hash_device_roster_statement(&s_g2).unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice_g2,
        Some(&dev_a2),
        Some(&roster_statement_to_json(&s_g2)),
    )
    .await;
    assert_eq!(st, 201, "gen2 condition (a) failed: {resp}");
    assert_eq!(resp["session_bound_device_id"], "dev_t312_a2");

    // Bob queries historical-signers -> sees BOTH gen 1 and gen 2 ordered ASC!
    let (st, hist) = send_request_opts(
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
    assert_eq!(st, 200);
    let stmts = hist["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 2);
    assert_eq!(stmts[0]["root_generation"], 1);
    assert_eq!(stmts[0]["statement_hash_hex"], hex::encode(h_g1));
    assert_eq!(stmts[1]["root_generation"], 2);
    assert_eq!(stmts[1]["statement_hash_hex"], hex::encode(h_g2));
}

#[tokio::test]
async fn t3_10b_f1_f10_f15_pq_device_anti_downgrade_across_roster_and_api() {
    let server = Story184TestServer::spawn(ServerOpts::default()).await;
    let alice = provision_actor(&server, "alice_t310b@veil.test", "Alice!Pass184", false).await;
    let dev_pq = enroll_v3_device(&server, &alice, "dev_t310b_pq", true).await;
    let rsk_a = gen_ed25519();
    let (_s1, h1, _) =
        register_root_with_devices(&server, &alice, &dev_pq, &[&dev_pq], &rsk_a).await;

    // Attempt to downgrade dev_pq from X25519MlKem768 -> X25519 in roster_seq=2.
    let mut down = dev_pq.to_roster_entry(RosterDeviceStatus::Active, None);
    down.kem_algorithm = RosterKemAlgorithm::X25519;
    down.public_key_mlkem.clear();
    let bad_s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![down],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_pq),
        Some(&roster_statement_to_json(&bad_s2)),
    )
    .await;
    assert_eq!(st, 400);
    assert_error_code(&resp, "DEVICE_ROSTER_INVALID");

    // GET /v1/users/{u}/devices/public-keys still returns verified PQ dev_pq at roster_seq=1.
    let (st, pk_resp) = send_dpop_json(
        &server,
        Method::GET,
        &format!(
            "/v1/users/{}/devices/public-keys?device_id={}",
            alice.user_id, dev_pq.device_id
        ),
        &alice,
        Some(&dev_pq),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pk_resp["devices"][0]["algorithm"], "x25519-mlkem768");
    assert_eq!(pk_resp["roster_statement"]["roster_seq"], 1);
}

// ===========================================================================
// TIER 4 — Multi-Actor Real-World Workloads (4 Tests)
// ===========================================================================

#[tokio::test]
async fn t4_01b_org_onboarding_device_pairing_signed_authority_and_team_publish() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;

    // 3-user org: Alice (Owner), Bob (Admin), Carol (Editor).
    let alice = provision_actor(&server, "alice_org@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_org@veil.test", "Bob!Pass18499", false).await;
    let carol = provision_actor(&server, "carol_org@veil.test", "Carol!Pass184", false).await;

    let dev_a1 = enroll_v3_device(&server, &alice, "dev_org_a1", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_org_b1", true).await;
    let dev_c1 = enroll_v3_device(&server, &carol, "dev_org_c1", true).await;

    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    let rsk_c = gen_ed25519();

    // Compute Identity SAS for each org member (8x4 RFC 4648 Base32).
    for (uid, rsk) in [
        (&alice.user_id, &rsk_a),
        (&bob.user_id, &rsk_b),
        (&carol.user_id, &rsk_c),
    ] {
        let sas = compute_identity_sas(
            uid,
            SigningAlgorithm::Ed25519,
            rsk.verifying_key().unwrap().as_bytes(),
        )
        .unwrap();
        assert_eq!(sas.len(), 39);
    }

    let (_sa1, ha1, _) =
        register_root_with_devices(&server, &alice, &dev_a1, &[&dev_a1], &rsk_a).await;
    register_root_with_devices(&server, &bob, &dev_b1, &[&dev_b1], &rsk_b).await;
    register_root_with_devices(&server, &carol, &dev_c1, &[&dev_c1], &rsk_c).await;

    // Alice pairs a second PQ device dev_a2 via #124 pairing digest/SAS.
    let alice_s2 = login_additional_session(&server, &alice).await;
    let dev_a2 = enroll_v3_device(&server, &alice_s2, "dev_org_a2", true).await;
    assert_eq!(dev_a2.status, "pending_approval");
    let pairing_digest = compute_device_pairing_digest(
        &alice.user_id,
        &dev_a2.device_id,
        dev_a2.algorithm,
        &dev_a2.x25519_pk_bytes(),
        &dev_a2.mlkem_pk_bytes(),
        &dev_a2.dsk.verifying_key().unwrap(),
    )
    .unwrap();
    let pairing_sas = compute_device_pairing_sas(
        &alice.user_id,
        &dev_a2.device_id,
        dev_a2.algorithm,
        &dev_a2.x25519_pk_bytes(),
        &dev_a2.mlkem_pk_bytes(),
        &dev_a2.dsk.verifying_key().unwrap(),
    )
    .unwrap();
    assert!(verify_device_pairing_sas(&pairing_sas, &pairing_digest));

    // Approve dev_a2 via roster_seq=2.
    let sa2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: ha1,
            issued_at: server.clock.now().timestamp(),
            entries: vec![
                dev_a1.to_roster_entry(RosterDeviceStatus::Active, None),
                dev_a2.to_roster_entry(RosterDeviceStatus::Active, None),
            ],
        },
        &rsk_a,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice,
        Some(&dev_a1),
        Some(&roster_statement_to_json(&sa2)),
    )
    .await;
    assert_eq!(st, 201, "approve dev_a2 failed: {resp}");

    // Publish WorkspaceAuthorityStatement[1] with Alice(Owner), Bob(Admin), Carol(Editor).
    let ws = "ws_org_onboard";
    let (_auth1, auth1_hash) = post_genesis_authority(
        &server,
        ws,
        &alice,
        &dev_a1,
        &rsk_a,
        &[
            (&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b),
            (&carol.user_id, WorkspaceAuthorityRole::Editor, &rsk_c),
        ],
        1,
    )
    .await;

    // Create manifest with inline strict_pq_hybrid WkekEpochCommitment[1] covering all 4 devices.
    let wkek1 = gen_secret_32();
    let now_ts = server.clock.now().timestamp();
    let comm1 = build_signed_commitment(
        &wkek1,
        ws,
        1,
        [0u8; 32],
        1,
        auth1_hash,
        WkekWrapPosture::StrictPqHybrid,
        &[&dev_a1, &dev_a2, &dev_b1, &dev_c1],
        &alice.user_id,
        1,
        2,
        Some(&dev_a1.device_id),
        &dev_a1.dsk,
        now_ts,
    );
    let (st, mresp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &alice,
        Some(&dev_a1),
        Some(&json!({
            "current_blob_id": "blob_org_m1",
            "key_version": 1,
            "device_id": dev_a1.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_a2, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_c1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201, "org manifest create failed: {mresp}");

    // Carol (Editor) publishes a team-pool document DEK wrapped under WKEK(v1).
    let doc_dek = gen_secret_32();
    let (st, dresp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/res_org_doc1/envelopes"),
        &carol,
        Some(&dev_c1),
        Some(&json!({
            "current_blob_id": "blob_org_doc1",
            "key_version": 1,
            "device_id": dev_c1.device_id,
            "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_org_doc1", &doc_dek, &wkek1, 1, 1),
        })),
    )
    .await;
    assert_eq!(st, 201, "team-pool doc create failed: {dresp}");

    // Every member (Alice dev_a2, Bob dev_b1, Carol dev_c1) unwraps WKEK, verifies HKDF key confirmation, and decrypts doc_dek!
    let expected_dek_bytes = doc_dek.with_lock(|b| Ok(b.to_vec())).unwrap();
    for (actor, dev) in [(&alice_s2, &dev_a2), (&bob, &dev_b1), (&carol, &dev_c1)] {
        let (st, mget) = send_dpop_json(
            &server,
            Method::GET,
            &format!(
                "/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws}&device_id={}",
                dev.device_id
            ),
            actor,
            Some(dev),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let unwrapped_wkek = unwrap_pq_envelope_json(&mget["envelopes"][0], dev);
        assert!(comm1.verify_wkek_key_commitment(&unwrapped_wkek).is_ok());

        let (st, dget) = send_dpop_json(
            &server,
            Method::GET,
            &format!(
                "/v1/keys/envelopes/res_org_doc1?workspace_id={ws}&device_id={}",
                dev.device_id
            ),
            actor,
            Some(dev),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let recovered_dek = unwrap_team_pool_dek_json(
            &dget["workspace_wrapped_dek"],
            &unwrapped_wkek,
            ws,
            "res_org_doc1",
        );
        assert_eq!(
            recovered_dek.with_lock(|b| Ok(b.to_vec())).unwrap(),
            expected_dek_bytes
        );
    }

    server.verify_full_audit_chain().await;
}

#[tokio::test]
async fn t4_03_server_single_device_loss_offline_recovery_key_without_deadlock() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;

    let alice = provision_actor(&server, "alice_loss@veil.test", "Alice!Pass184", false).await;
    let dev_laptop = enroll_v3_device(&server, &alice, "dev_laptop", true).await;

    // Derive RSK_alice from offline Bech32m Recovery Key!
    let recovery_key = generate_recovery_key(MemoryLockPolicy::NoLock).unwrap();
    let paper_bech32m = encode_recovery_key_bech32m(&recovery_key).unwrap();
    let rsk_orig =
        derive_recovery_ed25519_key(&recovery_key, &alice.user_id, MemoryLockPolicy::NoLock)
            .unwrap();
    let (_s1, h1, _) =
        register_root_with_devices(&server, &alice, &dev_laptop, &[&dev_laptop], &rsk_orig).await;

    // Create 2 workspaces with signed authority + manifest + WKEK commitment.
    let mut auth_hashes = Vec::new();
    let mut comm1_hashes = Vec::new();
    for ws in ["ws_loss_1", "ws_loss_2"] {
        let (_a, ah) =
            post_genesis_authority(&server, ws, &alice, &dev_laptop, &rsk_orig, &[], 1).await;
        let wkek1 = gen_secret_32();
        let comm1 = build_signed_commitment(
            &wkek1,
            ws,
            1,
            [0u8; 32],
            1,
            ah,
            WkekWrapPosture::StrictPqHybrid,
            &[&dev_laptop],
            &alice.user_id,
            1,
            1,
            Some(&dev_laptop.device_id),
            &dev_laptop.dsk,
            server.clock.now().timestamp(),
        );
        let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
        let (st, _) = send_dpop_json(
            &server,
            Method::POST,
            &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
            &alice,
            Some(&dev_laptop),
            Some(&json!({
                "current_blob_id": format!("blob_{ws}_v1"),
                "key_version": 1,
                "device_id": dev_laptop.device_id,
                "envelopes": [build_wrapped_envelope_json(&wkek1, &dev_laptop, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false)],
                "wkek_commitment": wkek_commitment_to_json(&comm1),
            })),
        )
        .await;
        assert_eq!(st, 201);
        auth_hashes.push(ah);
        comm1_hashes.push(ch1);
    }

    // Laptop is lost! Alice logs in on replacement device, enrolls (pending_approval), re-derives RSK from Bech32m paper key.
    let alice_rec = login_additional_session(&server, &alice).await;
    let dev_repl = enroll_v3_device(&server, &alice_rec, "dev_replacement", true).await;
    assert_eq!(dev_repl.status, "pending_approval");

    let decoded_rk = decode_recovery_key_bech32m(&paper_bech32m, MemoryLockPolicy::NoLock).unwrap();
    let rsk_recovered =
        derive_recovery_ed25519_key(&decoded_rk, &alice.user_id, MemoryLockPolicy::NoLock).unwrap();
    assert_eq!(
        rsk_recovered.verifying_key().unwrap().as_bytes(),
        rsk_orig.verifying_key().unwrap().as_bytes()
    );

    // Scoped pending_approval DPoP condition (b): revoke dev_laptop + activate dev_replacement atomically.
    let rev_ts = server.clock.now().timestamp();
    let mut entries = vec![
        dev_laptop.to_roster_entry(RosterDeviceStatus::Revoked, Some(rev_ts)),
        dev_repl.to_roster_entry(RosterDeviceStatus::Active, None),
    ];
    entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));
    let s2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: h1,
            issued_at: rev_ts,
            entries,
        },
        &rsk_recovered,
    )
    .unwrap();
    let (st, resp) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/identity/roster",
        &alice_rec,
        Some(&dev_repl),
        Some(&roster_statement_to_json(&s2)),
    )
    .await;
    assert_eq!(st, 201, "offline recovery failed: {resp}");
    assert_eq!(resp["revoked_device_ids"], json!(["dev_laptop"]));
    assert_eq!(resp["activated_device_ids"], json!(["dev_replacement"]));
    assert_eq!(
        resp["affected_stale_workspace_ids"],
        json!(["ws_loss_1", "ws_loss_2"])
    );
    assert_eq!(resp["session_bound_device_id"], "dev_replacement");

    // Lost laptop session immediately returns 401.
    let (s_old, _) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(s_old, 401);

    // Alice rotates both stale workspaces to v2 with chained commitments -> team-pool writes restored!
    for (idx, ws) in ["ws_loss_1", "ws_loss_2"].iter().enumerate() {
        let wkek2 = gen_secret_32();
        let comm2 = build_signed_commitment(
            &wkek2,
            ws,
            2,
            comm1_hashes[idx],
            1,
            auth_hashes[idx],
            WkekWrapPosture::StrictPqHybrid,
            &[&dev_repl],
            &alice.user_id,
            1,
            2,
            Some(&dev_repl.device_id),
            &dev_repl.dsk,
            server.clock.now().timestamp(),
        );
        let (st, rresp) = send_dpop_json(
            &server,
            Method::POST,
            "/v1/keys/rotate",
            &alice_rec,
            Some(&dev_repl),
            Some(&json!({
                "workspace_id": ws,
                "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "new_blob_id": format!("blob_{ws}_v2"),
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": dev_repl.device_id,
                "envelopes": [build_wrapped_envelope_json(&wkek2, &dev_repl, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false)],
                "wkek_commitment": wkek_commitment_to_json(&comm2),
            })),
        )
        .await;
        assert_eq!(st, 200, "rotate {ws} failed: {rresp}");

        let doc_dek = gen_secret_32();
        let (st_doc, _) = send_dpop_json(
            &server,
            Method::POST,
            &format!("/v1/workspaces/{ws}/resources/res_post_rec/envelopes"),
            &alice_rec,
            Some(&dev_repl),
            Some(&json!({
                "current_blob_id": format!("blob_{ws}_doc"),
                "key_version": 1,
                "device_id": dev_repl.device_id,
                "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_post_rec", &doc_dek, &wkek2, 2, 1),
            })),
        )
        .await;
        assert_eq!(st_doc, 201);
    }
}

#[tokio::test]
async fn t4_04_server_admin_break_glass_root_reset_and_post_reset_rebootstrap() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;

    let admin = provision_actor(&server, "admin_bg@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_bg@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_bg@veil.test", "Bob!Pass18499", false).await;

    let dev_adm = enroll_v3_device(&server, &admin, "dev_bg_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_bg_a", true).await;
    let dev_b1 = enroll_v3_device(&server, &bob, "dev_bg_b1", true).await;

    let rsk_a = gen_ed25519();
    let rsk_b1 = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;
    register_root_with_devices(&server, &bob, &dev_b1, &[&dev_b1], &rsk_b1).await;

    // 2 shared workspaces with Alice (Owner) + Bob (Editor).
    let mut auth1_hashes = Vec::new();
    let mut comm1_hashes = Vec::new();
    for ws in ["ws_bg_1", "ws_bg_2"] {
        let (_a, ah) = post_genesis_authority(
            &server,
            ws,
            &alice,
            &dev_a,
            &rsk_a,
            &[(&bob.user_id, WorkspaceAuthorityRole::Editor, &rsk_b1)],
            1,
        )
        .await;
        let wkek1 = gen_secret_32();
        let comm1 = build_signed_commitment(
            &wkek1,
            ws,
            1,
            [0u8; 32],
            1,
            ah,
            WkekWrapPosture::StrictPqHybrid,
            &[&dev_a, &dev_b1],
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
                "current_blob_id": format!("blob_{ws}_v1"),
                "key_version": 1,
                "device_id": dev_a.device_id,
                "envelopes": [
                    build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                    build_wrapped_envelope_json(&wkek1, &dev_b1, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                ],
                "wkek_commitment": wkek_commitment_to_json(&comm1),
            })),
        )
        .await;
        assert_eq!(st, 201);
        auth1_hashes.push(ah);
        comm1_hashes.push(ch1);
    }

    // Bob loses both device and Recovery Key -> Admin runs break-glass root/reset to rsk_b2.
    let rsk_b2 = gen_ed25519();
    let (st, reset_resp) = send_dpop_json(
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
    assert_eq!(reset_resp["root_identity"]["root_generation"], 2);
    assert_eq!(
        reset_resp["affected_stale_workspace_ids"],
        json!(["ws_bg_1", "ws_bg_2"])
    );

    // Bob logs in fresh, enrolls dev_b2 (pending), activates via condition (a).
    let bob_g2 = login_additional_session(&server, &bob).await;
    let dev_b2 = enroll_v3_device(&server, &bob_g2, "dev_bg_b2", true).await;
    assert_eq!(dev_b2.status, "pending_approval");
    let sb_g2 = sign_device_roster_statement(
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
        Some(&roster_statement_to_json(&sb_g2)),
    )
    .await;
    assert_eq!(st, 201);

    // Alice verifies Bob's new Identity SAS, updates Bob's member_root_pk in authority_seq=2, and rotates both workspaces to v2.
    let bob_new_sas = compute_identity_sas(
        &bob.user_id,
        SigningAlgorithm::Ed25519,
        rsk_b2.verifying_key().unwrap().as_bytes(),
    )
    .unwrap();
    assert_eq!(bob_new_sas.len(), 39);

    for (idx, ws) in ["ws_bg_1", "ws_bg_2"].iter().enumerate() {
        let mut members2 = vec![
            WorkspaceAuthorityMember {
                user_id: alice.user_id.clone(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rsk_a.verifying_key().unwrap().as_bytes().to_vec(),
            },
            WorkspaceAuthorityMember {
                user_id: bob.user_id.clone(),
                role: WorkspaceAuthorityRole::Editor,
                member_root_pk: rsk_b2.verifying_key().unwrap().as_bytes().to_vec(),
            },
        ];
        members2.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));
        let auth2 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: (*ws).to_owned(),
                authority_seq: 2,
                genesis_wk_version: 1,
                prev_hash: auth1_hashes[idx],
                signer_user_id: alice.user_id.clone(),
                issued_at: server.clock.now().timestamp(),
                members: members2,
            },
            &rsk_a,
        )
        .unwrap();
        let auth2_hash = hash_workspace_authority_statement(&auth2).unwrap();
        let (st, _) = send_dpop_json(
            &server,
            Method::POST,
            &format!("/v1/workspaces/{ws}/authority"),
            &alice,
            Some(&dev_a),
            Some(&authority_statement_to_json(&auth2)),
        )
        .await;
        assert_eq!(st, 201);

        let wkek2 = gen_secret_32();
        let comm2 = build_signed_commitment(
            &wkek2,
            ws,
            2,
            comm1_hashes[idx],
            2,
            auth2_hash,
            WkekWrapPosture::StrictPqHybrid,
            &[&dev_a, &dev_b2],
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
                "new_blob_id": format!("blob_{ws}_v2"),
                "new_key_version": 2,
                "expected_current_key_version": 1,
                "device_id": dev_a.device_id,
                "envelopes": [
                    build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                    build_wrapped_envelope_json(&wkek2, &dev_b2, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false),
                ],
                "wkek_commitment": wkek_commitment_to_json(&comm2),
            })),
        )
        .await;
        assert_eq!(st, 200);

        // Bob unwraps v2 and verifies HKDF key confirmation!
        let (st, env_get) = send_dpop_json(
            &server,
            Method::GET,
            &format!(
                "/v1/keys/envelopes/{WORKSPACE_MANIFEST_RESOURCE_ID}?workspace_id={ws}&device_id={}",
                dev_b2.device_id
            ),
            &bob_g2,
            Some(&dev_b2),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let bob_wkek2 = unwrap_pq_envelope_json(&env_get["envelopes"][0], &dev_b2);
        assert!(comm2.verify_wkek_key_commitment(&bob_wkek2).is_ok());
    }

    // Historical gen=1 roster remains readable via /historical-signers/{bob}/roster.
    let (st, hist) = send_request_opts(
        &server,
        Method::GET,
        &format!(
            "/v1/workspaces/ws_bg_1/historical-signers/{}/roster",
            bob.user_id
        ),
        Some(&alice),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let stmts = hist["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 2);
    assert_eq!(stmts[0]["root_generation"], 1);
    assert_eq!(stmts[1]["root_generation"], 2);
}

#[tokio::test]
async fn t4_14_global_admin_account_revocation_stale_cascade_and_recovery() {
    let server = Story184TestServer::spawn(ServerOpts {
        require_signed_rosters: true,
        require_device_pop: true,
        require_pq_hybrid_kem: false,
    })
    .await;

    let admin = provision_actor(&server, "admin_t414@veil.test", "Admin!Pass184", true).await;
    let alice = provision_actor(&server, "alice_t414@veil.test", "Alice!Pass184", false).await;
    let bob = provision_actor(&server, "bob_t414@veil.test", "Bob!Pass18499", false).await;

    let dev_adm = enroll_v3_device(&server, &admin, "dev_t414_adm", true).await;
    let dev_a = enroll_v3_device(&server, &alice, "dev_t414_a", true).await;
    let dev_b = enroll_v3_device(&server, &bob, "dev_t414_b", true).await;

    let rsk_a = gen_ed25519();
    let rsk_b = gen_ed25519();
    register_root_with_devices(&server, &alice, &dev_a, &[&dev_a], &rsk_a).await;
    register_root_with_devices(&server, &bob, &dev_b, &[&dev_b], &rsk_b).await;

    let ws = "ws_t414";
    let (_a1, ah1) = post_genesis_authority(
        &server,
        ws,
        &alice,
        &dev_a,
        &rsk_a,
        &[(&bob.user_id, WorkspaceAuthorityRole::Admin, &rsk_b)],
        1,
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
        &[&dev_a, &dev_b],
        &bob.user_id,
        1,
        1,
        Some(&dev_b.device_id),
        &dev_b.dsk,
        server.clock.now().timestamp(),
    );
    let ch1 = hash_wkek_epoch_commitment(&comm1).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/envelopes"),
        &bob,
        Some(&dev_b),
        Some(&json!({
            "current_blob_id": "blob_t414_v1",
            "key_version": 1,
            "device_id": dev_b.device_id,
            "envelopes": [
                build_wrapped_envelope_json(&wkek1, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
                build_wrapped_envelope_json(&wkek1, &dev_b, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 1, false),
            ],
            "wkek_commitment": wkek_commitment_to_json(&comm1),
        })),
    )
    .await;
    assert_eq!(st, 201);

    // GlobalAdmin revokes Bob's entire account -> Bob's devices/sessions/envelopes killed & ws marked stale!
    let (st, rev_resp) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/admin/accounts/{}/revoke", bob.user_id),
        &admin,
        Some(&dev_adm),
        None,
    )
    .await;
    assert_eq!(st, 200, "account revoke failed: {rev_resp}");
    assert_eq!(rev_resp["affected_stale_workspace_ids"], json!([ws]));

    // Bob's session/account is revoked (403 ACCOUNT_REVOKED or 401); team-pool writes blocked while stale (409 WKEK_EPOCH_STALE).
    let (s_bob, bob_err) = send_request_opts(
        &server,
        Method::GET,
        "/v1/devices",
        Some(&bob),
        false,
        None,
        None,
    )
    .await;
    assert_eq!(
        s_bob, 403,
        "expected 403 for revoked account, got {s_bob}: {bob_err}"
    );
    assert_error_code(&bob_err, "ACCOUNT_REVOKED");

    let (st_blocked, r_blocked) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/res_blocked_t414/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_blocked",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_blocked_t414", &gen_secret_32(), &wkek1, 1, 1),
        })),
    )
    .await;
    assert_eq!(st_blocked, 409);
    assert_error_code(&r_blocked, "WKEK_EPOCH_STALE");

    // Alice still verifies Bob's historical roster via /historical-signers/{bob}/roster (read-only preserved!).
    let (st_hist, hist) = send_request_opts(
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
    assert_eq!(st_hist, 200);
    assert_eq!(hist["statements"].as_array().unwrap().len(), 1);

    // Alice removes Bob in authority_seq=2 and rotates manifest v1->v2 -> workspace active again!
    let auth2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: ws.to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: ah1,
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
    let ah2 = hash_workspace_authority_statement(&auth2).unwrap();
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/authority"),
        &alice,
        Some(&dev_a),
        Some(&authority_statement_to_json(&auth2)),
    )
    .await;
    assert_eq!(st, 201);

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
    let (st, _) = send_dpop_json(
        &server,
        Method::POST,
        "/v1/keys/rotate",
        &alice,
        Some(&dev_a),
        Some(&json!({
            "workspace_id": ws,
            "resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "new_blob_id": "blob_t414_v2",
            "new_key_version": 2,
            "expected_current_key_version": 1,
            "device_id": dev_a.device_id,
            "envelopes": [build_wrapped_envelope_json(&wkek2, &dev_a, ws, WORKSPACE_MANIFEST_RESOURCE_ID, 2, false)],
            "wkek_commitment": wkek_commitment_to_json(&comm2),
        })),
    )
    .await;
    assert_eq!(st, 200);

    // Team-pool write succeeds under active v2!
    let (st_doc, _) = send_dpop_json(
        &server,
        Method::POST,
        &format!("/v1/workspaces/{ws}/resources/res_resumed_t414/envelopes"),
        &alice,
        Some(&dev_a),
        Some(&json!({
            "current_blob_id": "blob_resumed",
            "key_version": 1,
            "device_id": dev_a.device_id,
            "workspace_wrapped_dek": build_team_pool_dek_json(ws, "res_resumed_t414", &gen_secret_32(), &wkek2, 2, 1),
        })),
    )
    .await;
    assert_eq!(st_doc, 201);
    server.verify_full_audit_chain().await;
}
