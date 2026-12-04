//! Persistence and HTTP integration tests for Phase 1 Stories #18 and #21:
//! - Device X25519 public-key enrollment, listing, invalid/low-order key rejection,
//!   and duplicate `device_id` conflict detection across users
//! - Opaque resource & wrapped-only key envelope CRUD, version monotonicity,
//!   rollback/substitution rejection, and atomic key rotation
//! - Cascade revocation on device revocation, workspace/resource role revocation,
//!   and permanent user account revocation
//! - Admin RBAC/ABAC policy CRUD APIs (`/v1/policies/{workspace_id}...`), step-up
//!   & admin enforcement, and deterministic end-to-end policy evaluation
//! - Tamper-evident SHA-256 hash-chained audit log verification detecting both
//!   modified fields and deleted rows with zero secret leakage

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{TimeZone as _, Utc};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_core::crypto::{CipherSuite, KeyWrapAlgorithm};
use veil_core::storage::BlobId;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_server::{
    AbacCondition, AbacEffect, AccessMode, AccountRole, AccountStatus, AppState, Argon2Config,
    AuditChainViolation, AuditStore as _, BOOTSTRAP_TOKEN_HEADER, CapabilityConstraints,
    Clock as _, DeviceKeyStatus, DeviceTrustPosture, EvaluationContext, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore as _,
    OpaqueResourceRecord, PolicyAction, PolicyDecision, PolicyPrincipal, PolicyScope,
    PolicyStore as _, STEP_UP_HEADER, SecretBytes32, SecretString, ServerConfig, ServerError,
    TestClock, WorkspaceRole, WrappedEnvelopeStatus, WrappedKeyEnvelopeRecord, build_router,
    evaluate_policy, verify_audit_chain,
};
use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret};

struct PolicyVaultTestServer {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    policy_store: Arc<InMemoryPolicyStore>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    audit_store: Arc<InMemoryAuditStore>,
    bootstrap_token: String,
    _handle: tokio::task::JoinHandle<()>,
}

impl PolicyVaultTestServer {
    async fn spawn() -> Self {
        let initial_time = Utc.with_ymd_and_hms(2026, 6, 3, 14, 0, 0).single().unwrap();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());
        let bootstrap_token = "veil_policy_vault_bootstrap_secret_99".to_owned();

        let mut config = ServerConfig::from_lookup(|_| None).unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x3c; 32]);
        config.using_dev_totp_key = false;
        config.access_token_ttl_secs = 300;
        config.refresh_token_ttl_secs = 900;
        config.step_up_ttl_secs = 300;
        config.admin_bootstrap_token = Some(SecretString::new(bootstrap_token.clone()));

        let state = AppState::with_stores(
            Arc::new(config),
            identity_store,
            Arc::clone(&policy_store) as Arc<dyn veil_server::PolicyStore>,
            Arc::clone(&key_vault) as Arc<dyn veil_server::KeyVaultStore>,
            Arc::clone(&audit_store) as Arc<dyn veil_server::AuditStore>,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let router = build_router(state);

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            base_url: format!("http://{addr}"),
            client: Client::new(),
            clock,
            policy_store,
            key_vault,
            audit_store,
            bootstrap_token,
            _handle: handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    fn generate_totp(&self, secret_base32: &str) -> String {
        let secret = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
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
        let unix_secs = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix_secs)
    }

    async fn provision_actor_with_step_up(
        &self,
        username: &str,
        password: &str,
        is_admin: bool,
    ) -> (String, String, String) {
        let user_id = if is_admin {
            let resp: Value = self
                .client
                .post(self.url("/v1/admin/bootstrap"))
                .header(BOOTSTRAP_TOKEN_HEADER, &self.bootstrap_token)
                .json(&json!({ "username": username, "password": password }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            resp["user_id"].as_str().unwrap().to_owned()
        } else {
            let resp: Value = self
                .client
                .post(self.url("/v1/auth/register"))
                .json(&json!({ "username": username, "password": password }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            resp["user_id"].as_str().unwrap().to_owned()
        };

        let login: Value = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let access = login["access_token"].as_str().unwrap().to_owned();

        let enroll: Value = self
            .client
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = self.generate_totp(enroll["secret_base32"].as_str().unwrap());

        let confirm: Value = self
            .client
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let step_up = confirm["step_up_token"].as_str().unwrap().to_owned();

        (user_id, access, step_up)
    }
}

fn valid_x25519_key(seed: u8) -> [u8; 32] {
    let secret = StaticSecret::from([seed; 32]);
    *DalekPublicKey::from(&secret).as_bytes()
}

fn valid_x25519_b64(seed: u8) -> String {
    BASE64_STANDARD.encode(valid_x25519_key(seed))
}

fn make_envelope(
    ws: &WorkspaceId,
    res: &ResourceId,
    user: &UserId,
    dev: &DeviceId,
    key_version: u32,
    eph_seed: u8,
    now: chrono::DateTime<Utc>,
) -> WrappedKeyEnvelopeRecord {
    WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: ws.clone(),
        resource_id: res.clone(),
        recipient_user_id: user.clone(),
        recipient_device_id: dev.clone(),
        key_version,
        wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: valid_x25519_key(eph_seed),
        nonce: [0xA5; 12],
        wrapped_key_ciphertext: vec![0x7E; 32],
        integrity_tag: [0x33; 16],
        aad_context: format!(
            "{}:{}:{}:v{key_version}",
            ws.as_str(),
            res.as_str(),
            dev.as_str()
        )
        .into_bytes(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    }
}

#[tokio::test]
async fn device_enrollment_validation_listing_conflicts_and_cascade_revocation() {
    let srv = PolicyVaultTestServer::spawn().await;
    let (_admin_id_str, admin_access, admin_step_up) = srv
        .provision_actor_with_step_up("admin_dev@veil.test", "AdminDevSecret!2026", true)
        .await;
    let (alice_id_str, alice_access, alice_step_up) = srv
        .provision_actor_with_step_up("alice@veil.test", "AliceSecretPass!2026", false)
        .await;
    let (_bob_id_str, bob_access, bob_step_up) = srv
        .provision_actor_with_step_up("bob@veil.test", "BobSecretPass!2026", false)
        .await;

    // 1. Reject invalid X25519 public keys (wrong length, bad b64, all-zero, low-order point).
    let low_order_order8 = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    for bad_key in [
        "not_base64!!!".to_owned(),
        BASE64_STANDARD.encode([0x42u8; 31]),
        BASE64_STANDARD.encode([0x00u8; 32]),
        BASE64_STANDARD.encode(low_order_order8),
    ] {
        let resp = srv
            .client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(&alice_access)
            .header(STEP_UP_HEADER, &alice_step_up)
            .json(&json!({ "device_id": "dev_bad_01", "public_key_b64": bad_key }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "INVALID_PUBLIC_KEY");
    }

    // 2. Enroll valid 32-byte X25519 device key for Alice; self-asserted `trust_posture: managed`
    //    MUST be ignored in favor of server-controlled default (`trusted`).
    let alice_pk_b64 = valid_x25519_b64(0x21);
    let enroll_ok = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "device_id": "dev_alice_laptop",
            "public_key_b64": alice_pk_b64,
            "label": "Workstation-1",
            "trust_posture": "managed"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_ok.status(), StatusCode::OK);
    let enroll_body: Value = enroll_ok.json().await.unwrap();
    assert_eq!(enroll_body["device_id"], "dev_alice_laptop");
    assert_eq!(enroll_body["user_id"], alice_id_str);
    assert_eq!(enroll_body["public_key_b64"], alice_pk_b64);
    assert_eq!(enroll_body["status"], "active");
    assert_eq!(enroll_body["trust_posture"], "trusted");

    // Non-admin cannot elevate device trust posture; admin with TOTP step-up can.
    let non_admin_posture = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_alice_laptop/posture"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({ "trust_posture": "managed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(non_admin_posture.status(), StatusCode::FORBIDDEN);
    let non_admin_err: Value = non_admin_posture.json().await.unwrap();
    assert_eq!(non_admin_err["error"]["code"], "ADMIN_REQUIRED");

    let admin_posture = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_alice_laptop/posture"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({ "trust_posture": "managed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_posture.status(), StatusCode::OK);
    let elevated_body: Value = admin_posture.json().await.unwrap();
    assert_eq!(elevated_body["trust_posture"], "managed");

    // 3. Reject duplicate device_id from Bob (cross-user conflict) and Alice (same user).
    let cross_user = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .json(&json!({
            "device_id": "dev_alice_laptop",
            "public_key_b64": valid_x25519_b64(0x22)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_user.status(), StatusCode::CONFLICT);
    let cross_body: Value = cross_user.json().await.unwrap();
    assert_eq!(cross_body["error"]["code"], "DEVICE_ID_CONFLICT");

    let dup_same = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "device_id": "dev_alice_laptop",
            "public_key_b64": valid_x25519_b64(0x23)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_same.status(), StatusCode::CONFLICT);

    // 4. GET /v1/devices lists Alice's device.
    let list_resp: Value = srv
        .client
        .get(srv.url("/v1/devices"))
        .bearer_auth(&alice_access)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_resp["devices"].as_array().unwrap().len(), 1);
    assert_eq!(list_resp["devices"][0]["device_id"], "dev_alice_laptop");
    assert_eq!(list_resp["devices"][0]["trust_posture"], "managed");

    // 5. Store opaque resources & wrapped envelopes for Alice's device; verify workspace-scoped
    //    vault persistence and confirm un-gated placeholder endpoint fails closed.
    let ws = WorkspaceId::new("ws_vault_01").unwrap();
    let res = ResourceId::new("res_opaque_01").unwrap();
    let alice_uid = UserId::new(&alice_id_str).unwrap();
    let alice_dev = DeviceId::new("dev_alice_laptop").unwrap();
    let now = srv.clock.now();

    srv.key_vault
        .create_opaque_resource(OpaqueResourceRecord {
            workspace_id: ws.clone(),
            resource_id: res.clone(),
            current_blob_id: BlobId::new("blob_opaque_v1").unwrap(),
            current_key_version: 1,
            classification_tags: vec!["tier:restricted".to_owned()],
            created_by: alice_uid.clone(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let env_v1 = make_envelope(&ws, &res, &alice_uid, &alice_dev, 1, 0x51, now);
    srv.key_vault
        .store_wrapped_envelope(env_v1.clone())
        .await
        .unwrap();

    let stored_active = srv
        .key_vault
        .list_wrapped_envelopes(&ws, &res, Some(&alice_uid), true)
        .await
        .unwrap();
    assert_eq!(stored_active.len(), 1);
    assert_eq!(stored_active[0].key_version, 1);

    // Policy-enforced GET /v1/keys/envelopes/{resource_id} MUST fail closed with 403
    // NO_ROLE_ASSIGNMENT and zero envelope data when Alice has no workspace role.
    let unauthorized_resp = srv
        .client
        .get(srv.url(
            "/v1/keys/envelopes/res_opaque_01?workspace_id=ws_vault_01&device_id=dev_alice_laptop",
        ))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized_resp.status(), StatusCode::FORBIDDEN);
    let unauthorized_body: Value = unauthorized_resp.json().await.unwrap();
    assert_eq!(unauthorized_body["error"]["code"], "NO_ROLE_ASSIGNMENT");
    assert!(unauthorized_body.get("envelopes").is_none());

    // Bob cannot revoke Alice's device.
    let bob_revoke = srv
        .client
        .post(srv.url("/v1/devices/dev_alice_laptop/revoke"))
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_revoke.status(), StatusCode::FORBIDDEN);

    // 6. Alice revokes her device -> atomically cascade-revokes active wrapped envelopes.
    let revoke_resp = srv
        .client
        .post(srv.url("/v1/devices/dev_alice_laptop/revoke"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let revoke_body: Value = revoke_resp.json().await.unwrap();
    assert_eq!(revoke_body["status"], "revoked");
    assert_eq!(revoke_body["revoked_envelopes"], 1);

    // Active envelopes in KeyVaultStore are now empty; storing a new v1 envelope for the revoked
    // device fails with DEVICE_KEY_REVOKED.
    let post_revoke_active = srv
        .key_vault
        .list_wrapped_envelopes(&ws, &res, Some(&alice_uid), true)
        .await
        .unwrap();
    assert_eq!(post_revoke_active.len(), 0);

    let err = srv
        .key_vault
        .store_wrapped_envelope(make_envelope(
            &ws, &res, &alice_uid, &alice_dev, 1, 0x52, now,
        ))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ServerError::Conflict {
            code: "DEVICE_KEY_REVOKED",
            ..
        }
    ));

    // Audit chain recorded enrollment, posture update, denied retrieval, and revocation cleanly.
    assert_eq!(srv.audit_store.verify_chain().await.unwrap(), 4);
}

#[tokio::test]
async fn envelope_version_monotonicity_rollback_protection_and_atomic_rotation() {
    let srv = PolicyVaultTestServer::spawn().await;
    let (user_id_str, user_access, user_step_up) = srv
        .provision_actor_with_step_up("rotator@veil.test", "RotatorSecret!2026", false)
        .await;
    let uid = UserId::new(&user_id_str).unwrap();
    let dev = DeviceId::new("dev_rot_01").unwrap();
    let ws = WorkspaceId::new("ws_rot_01").unwrap();
    let res = ResourceId::new("res_rot_01").unwrap();
    let now = srv.clock.now();

    let enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&user_access)
        .header(STEP_UP_HEADER, &user_step_up)
        .json(&json!({
            "device_id": "dev_rot_01",
            "public_key_b64": valid_x25519_b64(0x31)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll.status(), StatusCode::OK);

    srv.key_vault
        .create_opaque_resource(OpaqueResourceRecord {
            workspace_id: ws.clone(),
            resource_id: res.clone(),
            current_blob_id: BlobId::new("blob_v1").unwrap(),
            current_key_version: 1,
            classification_tags: vec!["tier:internal".to_owned()],
            created_by: uid.clone(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    // Pre-planting a future key_version > current_key_version outside rotate_resource_keys
    // MUST be rejected with KEY_VERSION_MISMATCH.
    let future_err = srv
        .key_vault
        .store_wrapped_envelope(make_envelope(&ws, &res, &uid, &dev, 2, 0x60, now))
        .await
        .unwrap_err();
    assert!(matches!(
        future_err,
        ServerError::Conflict {
            code: "KEY_VERSION_MISMATCH",
            ..
        }
    ));

    // Inconsistent (status, revoked_at) envelope states MUST be rejected before persistence.
    let mut bad_active = make_envelope(&ws, &res, &uid, &dev, 1, 0x60, now);
    bad_active.revoked_at = Some(now);
    assert!(matches!(
        srv.key_vault.store_wrapped_envelope(bad_active).await,
        Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            ..
        })
    ));
    let mut bad_revoked = make_envelope(&ws, &res, &uid, &dev, 1, 0x60, now);
    bad_revoked.status = WrappedEnvelopeStatus::Revoked;
    bad_revoked.revoked_at = None;
    assert!(matches!(
        srv.key_vault.store_wrapped_envelope(bad_revoked).await,
        Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            ..
        })
    ));

    // Store v1 envelope.
    srv.key_vault
        .store_wrapped_envelope(make_envelope(&ws, &res, &uid, &dev, 1, 0x61, now))
        .await
        .unwrap();

    // Substitution attempt (duplicate (ws, res, device, key_version=1)) rejected.
    let dup_err = srv
        .key_vault
        .store_wrapped_envelope(make_envelope(&ws, &res, &uid, &dev, 1, 0x62, now))
        .await
        .unwrap_err();
    assert!(matches!(
        dup_err,
        ServerError::Conflict {
            code: "ENVELOPE_VERSION_CONFLICT",
            ..
        }
    ));

    // Rotate v1 -> v2 atomically.
    let v2_env = make_envelope(&ws, &res, &uid, &dev, 2, 0x63, now);
    let rot = srv
        .key_vault
        .rotate_resource_keys(
            &ws,
            &res,
            BlobId::new("blob_v2").unwrap(),
            2,
            vec![v2_env],
            now,
        )
        .await
        .unwrap();
    assert_eq!(rot.resource.current_key_version, 2);
    assert_eq!(rot.resource.current_blob_id.as_str(), "blob_v2");
    assert_eq!(rot.revoked_previous_envelopes, 1);
    assert_eq!(rot.stored_new_envelopes, 1);

    // Only v2 is active; v1 is revoked.
    let active = srv
        .key_vault
        .list_wrapped_envelopes(&ws, &res, Some(&uid), true)
        .await
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].key_version, 2);

    // Rollback attempt (rotate to v2 or v1, or store v1 envelope, or update resource to v1) rejected.
    let rollback_rot = srv
        .key_vault
        .rotate_resource_keys(&ws, &res, BlobId::new("blob_v1").unwrap(), 2, vec![], now)
        .await
        .unwrap_err();
    assert!(matches!(
        rollback_rot,
        ServerError::Conflict {
            code: "KEY_VERSION_ROLLBACK",
            ..
        }
    ));

    let rollback_env = srv
        .key_vault
        .store_wrapped_envelope(make_envelope(&ws, &res, &uid, &dev, 1, 0x64, now))
        .await
        .unwrap_err();
    assert!(matches!(
        rollback_env,
        ServerError::Conflict {
            code: "KEY_VERSION_ROLLBACK",
            ..
        }
    ));

    let rollback_res = srv
        .key_vault
        .update_opaque_resource(OpaqueResourceRecord {
            workspace_id: ws.clone(),
            resource_id: res.clone(),
            current_blob_id: BlobId::new("blob_v1").unwrap(),
            current_key_version: 1,
            classification_tags: vec![],
            created_by: uid,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        rollback_res,
        ServerError::Conflict {
            code: "KEY_VERSION_ROLLBACK",
            ..
        }
    ));
}

#[tokio::test]
async fn policy_admin_crud_cascade_revocation_and_tamper_evident_audit_chain() {
    let srv = PolicyVaultTestServer::spawn().await;
    let (_admin_id, admin_access, admin_step_up) = srv
        .provision_actor_with_step_up("admin@veil.test", "AdminSecretPass!2026", true)
        .await;
    let (user_id_str, user_access, user_step_up) = srv
        .provision_actor_with_step_up("editor@veil.test", "EditorSecretPass!2026", false)
        .await;

    // Non-admin cannot call policy admin APIs.
    let non_admin = srv
        .client
        .post(srv.url("/v1/policies/ws_gov/roles"))
        .bearer_auth(&user_access)
        .header(STEP_UP_HEADER, &user_step_up)
        .json(&json!({ "user_id": user_id_str, "role": "editor" }))
        .send()
        .await
        .unwrap();
    assert_eq!(non_admin.status(), StatusCode::FORBIDDEN);
    let non_admin_body: Value = non_admin.json().await.unwrap();
    assert_eq!(non_admin_body["error"]["code"], "ADMIN_REQUIRED");

    // Admin without TOTP step-up header is blocked.
    let no_step_up = srv
        .client
        .post(srv.url("/v1/policies/ws_gov/roles"))
        .bearer_auth(&admin_access)
        .json(&json!({ "user_id": user_id_str, "role": "editor" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_step_up.status(), StatusCode::FORBIDDEN);

    // 1. Assign Editor role in ws_gov via Admin API.
    let assign = srv
        .client
        .post(srv.url("/v1/policies/ws_gov/roles"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({ "user_id": user_id_str, "role": "editor" }))
        .send()
        .await
        .unwrap();
    assert_eq!(assign.status(), StatusCode::CREATED);

    // 2. Create ABAC rule downgrading `tier:restricted` resources to ViewOnly + watermark.
    let create_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_gov/rules"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "effect": "allow",
            "priority": 100,
            "condition": {
                "type": "all",
                "conditions": [
                    { "type": "ip_in_cidrs", "cidrs": ["10.0.0.0/8"] },
                    { "type": "resource_has_any_tag", "tags": ["tier:restricted"] }
                ]
            },
            "capabilities": {
                "access_mode": "view_only",
                "watermark_required": true,
                "watermark_label": "BOARD_ONLY",
                "max_session_ttl_secs": 300
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created_rule_json: Value = create_resp.json().await.unwrap();
    let rule_id = created_rule_json["rule_id"].as_str().unwrap().to_owned();

    // Update rule priority via PUT /v1/policies/{ws}/rules/{rule_id}.
    let update_resp = srv
        .client
        .put(srv.url(&format!("/v1/policies/ws_gov/rules/{rule_id}")))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "effect": "allow",
            "priority": 200,
            "condition": {
                "type": "all",
                "conditions": [
                    { "type": "ip_in_cidrs", "cidrs": ["10.0.0.0/8"] },
                    { "type": "resource_has_any_tag", "tags": ["tier:restricted"] }
                ]
            },
            "capabilities": {
                "access_mode": "view_only",
                "watermark_required": true,
                "watermark_label": "BOARD_ONLY",
                "max_session_ttl_secs": 300
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(update_resp.status(), StatusCode::OK);
    let updated_rule_json: Value = update_resp.json().await.unwrap();
    assert_eq!(updated_rule_json["priority"], 200);

    // 3. Evaluate persisted roles & rules with pure deterministic evaluator.
    let ws = WorkspaceId::new("ws_gov").unwrap();
    let res = ResourceId::new("res_board_01").unwrap();
    let uid = UserId::new(&user_id_str).unwrap();
    let role_bindings = srv
        .policy_store
        .list_role_assignments(&ws, false)
        .await
        .unwrap();
    let abac_rules = srv.policy_store.list_abac_rules(&ws, false).await.unwrap();

    let decision = evaluate_policy(
        &PolicyPrincipal {
            user_id: uid.clone(),
            account_role: AccountRole::User,
            account_status: AccountStatus::Active,
        },
        &EvaluationContext {
            now: srv.clock.now(),
            client_ip: Some("10.10.1.5".parse().unwrap()),
            device_id: Some(DeviceId::new("dev_ed_01").unwrap()),
            device_status: Some(DeviceKeyStatus::Active),
            device_posture: Some(DeviceTrustPosture::Managed),
            mfa_verified_at: Some(srv.clock.now()),
            resource_tags: vec!["tier:restricted".to_owned()],
        },
        PolicyAction::KeyUnwrapRead,
        &PolicyScope::Resource {
            workspace_id: ws.clone(),
            resource_id: res.clone(),
        },
        &role_bindings,
        &abac_rules,
    );
    assert_eq!(
        decision,
        PolicyDecision::Allow {
            capabilities: CapabilityConstraints {
                access_mode: AccessMode::ViewOnly,
                watermark_required: true,
                watermark_label: Some("BOARD_ONLY".to_owned()),
                max_session_ttl_secs: Some(300),
            },
            matched_rule_ids: vec![Uuid::parse_str(&rule_id).unwrap()],
        }
    );

    // 4. Replace workspace policy via PUT /v1/policies/{ws} and delete rule via DELETE.
    let replace = srv
        .client
        .put(srv.url("/v1/policies/ws_gov"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "rules": [{
                "effect": "deny",
                "priority": 500,
                "condition": { "type": "device_posture_in", "postures": ["untrusted"] },
                "enabled": true
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replace.status(), StatusCode::OK);
    let replaced_body: Value = replace.json().await.unwrap();
    let deny_rule_id = replaced_body["rules"][0]["rule_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let del = srv
        .client
        .delete(srv.url(&format!("/v1/policies/ws_gov/rules/{deny_rule_id}")))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);

    // 5. Enroll device + store wrapped envelope for editor, then revoke workspace role
    //    and verify cascade revocation of wrapped envelopes!
    let dev = DeviceId::new("dev_ed_01").unwrap();
    let enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&user_access)
        .header(STEP_UP_HEADER, &user_step_up)
        .json(&json!({
            "device_id": "dev_ed_01",
            "public_key_b64": valid_x25519_b64(0x41)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll.status(), StatusCode::OK);

    let now = srv.clock.now();
    srv.key_vault
        .create_opaque_resource(OpaqueResourceRecord {
            workspace_id: ws.clone(),
            resource_id: res.clone(),
            current_blob_id: BlobId::new("blob_gov_01").unwrap(),
            current_key_version: 1,
            classification_tags: vec!["tier:restricted".to_owned()],
            created_by: uid.clone(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    srv.key_vault
        .store_wrapped_envelope(make_envelope(&ws, &res, &uid, &dev, 1, 0x71, now))
        .await
        .unwrap();

    let revoke_role = srv
        .client
        .delete(srv.url(&format!("/v1/policies/ws_gov/roles/{user_id_str}")))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_role.status(), StatusCode::OK);
    let revoke_role_body: Value = revoke_role.json().await.unwrap();
    assert_eq!(revoke_role_body["revoked"], true);
    assert_eq!(revoke_role_body["revoked_envelopes"], 1);

    let remaining = srv
        .key_vault
        .list_wrapped_envelopes(&ws, &res, Some(&uid), true)
        .await
        .unwrap();
    assert_eq!(remaining.len(), 0);

    // 6. Store another envelope in another workspace, then revoke user account -> cascades!
    let ws2 = WorkspaceId::new("ws_other").unwrap();
    let res2 = ResourceId::new("res_other_01").unwrap();
    srv.key_vault
        .create_opaque_resource(OpaqueResourceRecord {
            workspace_id: ws2.clone(),
            resource_id: res2.clone(),
            current_blob_id: BlobId::new("blob_other_01").unwrap(),
            current_key_version: 1,
            classification_tags: vec![],
            created_by: uid.clone(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    srv.key_vault
        .store_wrapped_envelope(make_envelope(&ws2, &res2, &uid, &dev, 1, 0x72, now))
        .await
        .unwrap();

    let revoke_acct = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{user_id_str}/revoke")))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_acct.status(), StatusCode::OK);
    let revoke_acct_body: Value = revoke_acct.json().await.unwrap();
    assert_eq!(revoke_acct_body["revoked_devices"], 1);
    assert_eq!(revoke_acct_body["revoked_envelopes"], 1);

    // 7. Verify tamper-evident audit chain via HTTP endpoint & direct tampering detection.
    let audit_http: Value = srv
        .client
        .get(srv.url("/v1/admin/audit-log"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let verified_count = audit_http["verified_entries"].as_u64().unwrap();
    assert!(verified_count >= 8);

    let entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    assert_eq!(verify_audit_chain(&entries), Ok(()));

    // Tampering with a stored field MUST be detected.
    let mut modified = entries.clone();
    modified[2].action = "tampered_action".to_owned();
    assert_eq!(
        verify_audit_chain(&modified),
        Err(AuditChainViolation::EntryHashMismatch { seq: 3 })
    );

    // Deleting a row MUST be detected.
    let mut deleted = entries;
    deleted.remove(1);
    assert_eq!(
        verify_audit_chain(&deleted),
        Err(AuditChainViolation::SequenceGap {
            expected_seq: 2,
            actual_seq: 3,
        })
    );

    // Verify WorkspaceRole enum round-trip helper check.
    assert_eq!(
        WorkspaceRole::from_db_str(WorkspaceRole::Owner.as_db_str()).unwrap(),
        WorkspaceRole::Owner
    );
    assert_eq!(
        AbacEffect::from_db_str(AbacEffect::Deny.as_db_str()).unwrap(),
        AbacEffect::Deny
    );
    let _ = AbacCondition::Always;
}
