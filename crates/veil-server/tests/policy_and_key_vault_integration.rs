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
    Clock as _, DeviceKeyStatus, DeviceTrustPosture, EvaluationContext, HardwareIsolationPosture,
    InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    KeyVaultStore as _, OpaqueResourceRecord, PolicyAction, PolicyDecision, PolicyPrincipal,
    PolicyScope, PolicyStore as _, STEP_UP_HEADER, SecretBytes32, SecretString, ServerConfig,
    ServerError, TestClock, WkekEpochStatus, WorkspaceRole, WrappedEnvelopeStatus,
    WrappedKeyEnvelopeRecord, build_router, evaluate_policy, verify_audit_chain,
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
        Self::spawn_with_config(|_| {}).await
    }

    async fn spawn_with_config(customize: impl FnOnce(&mut ServerConfig)) -> Self {
        let initial_time = Utc.with_ymd_and_hms(2026, 6, 3, 14, 0, 0).single().unwrap();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());
        let bootstrap_token = "veil_policy_vault_bootstrap_secret_99".to_owned();

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "3c".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x3c; 32]);
        config.using_dev_totp_key = false;
        config.access_token_ttl_secs = 300;
        config.refresh_token_ttl_secs = 900;
        config.step_up_ttl_secs = 300;
        config.admin_bootstrap_token = Some(SecretString::new(bootstrap_token.clone()));
        customize(&mut config);

        let key_vault = Arc::new(InMemoryKeyVaultStore::with_max_devices_per_user(
            config.max_devices_per_user,
        ));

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
            .json(&json!({ "current_password": password }))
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
        kem_ciphertext: None,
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
    let dup_same_body: Value = dup_same.json().await.unwrap();
    assert_eq!(
        cross_body["error"], dup_same_body["error"],
        "cross-user and same-user duplicate device_id conflicts must return identical error payloads"
    );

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

    // Bob cannot revoke Alice's device (normalized to 404 NOT_FOUND for non-admins to hide existence).
    let bob_revoke = srv
        .client
        .post(srv.url("/v1/devices/dev_alice_laptop/revoke"))
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_revoke.status(), StatusCode::NOT_FOUND);
    let bob_revoke_body: Value = bob_revoke.json().await.unwrap();
    assert_eq!(bob_revoke_body["error"]["code"], "NOT_FOUND");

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

    // Audit chain recorded admin bootstrap, enrollment, posture update, denied retrieval,
    // denied foreign device revoke, and Alice's revocation cleanly.
    assert_eq!(srv.audit_store.verify_chain().await.unwrap(), 6);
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
            None,
            vec![v2_env],
            false,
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
        .rotate_resource_keys(
            &ws,
            &res,
            BlobId::new("blob_v1").unwrap(),
            2,
            None,
            vec![],
            false,
            now,
        )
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
            device_hardware_isolation: Some(HardwareIsolationPosture::SoftwareOnly),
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

#[tokio::test]
async fn hardware_isolation_posture_enforces_no_self_escalation_and_abac_gating() {
    let srv = PolicyVaultTestServer::spawn().await;
    let (_admin_uid, admin_access, admin_step_up) = srv
        .provision_actor_with_step_up("hw_admin@veil.test", "HwAdminPass!2026", true)
        .await;
    let (alice_uid, alice_access, alice_step_up) = srv
        .provision_actor_with_step_up("hw_alice@veil.test", "HwAlicePass!2026", false)
        .await;

    let alice_pk_b64 = valid_x25519_b64(41);

    // 1. Self-enrollment MUST ignore any client-injected `hardware_isolation_posture`
    //    and ALWAYS initialize to `software_only`.
    let enroll_resp = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "device_id": "dev_alice_hw_01",
            "public_key_b64": alice_pk_b64,
            "label": "Alice Hardware Test Device",
            "trust_posture": "managed",
            "hardware_isolation_posture": "windows_vbs_enclave"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_resp.status(), StatusCode::OK);
    let enroll_body: Value = enroll_resp.json().await.unwrap();
    assert_eq!(enroll_body["trust_posture"], "trusted");
    assert_eq!(enroll_body["hardware_isolation_posture"], "software_only");

    // 2. Non-admin user MUST NOT be able to elevate hardware isolation posture.
    let non_admin_attempt = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_alice_hw_01/hardware-posture"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "hardware_isolation_posture": "apple_secure_enclave",
            "attestation_reference": "forged-client-claim"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(non_admin_attempt.status(), StatusCode::FORBIDDEN);

    // 3. Configure workspace role + ABAC policy requiring Windows VBS or Apple Secure Enclave.
    let role_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_hw_strict/roles"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "user_id": alice_uid,
            "role": "editor"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(role_resp.status(), StatusCode::CREATED);

    let abac_rule_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_hw_strict/rules"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "effect": "allow",
            "priority": 100,
            "condition": {
                "type": "hardware_isolation_in",
                "postures": ["windows_vbs_enclave", "apple_secure_enclave"]
            },
            "capabilities": {
                "access_mode": "editable",
                "watermark_required": true
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(abac_rule_resp.status(), StatusCode::CREATED);

    // Verify empty postures list is rejected with 400 Bad Request.
    let invalid_rule_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_hw_strict/rules"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "effect": "allow",
            "priority": 50,
            "condition": {
                "type": "hardware_isolation_in",
                "postures": []
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid_rule_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Evaluate ABAC while device is still `software_only` -> MUST DENY.
    let ws = WorkspaceId::new("ws_hw_strict").unwrap();
    let res = ResourceId::new("res_hw_secret").unwrap();
    let uid = UserId::new(&alice_uid).unwrap();
    let role_bindings = srv
        .policy_store
        .list_user_role_assignments(&ws, &uid)
        .await
        .unwrap();
    let abac_rules = srv.policy_store.list_abac_rules(&ws, false).await.unwrap();
    let principal = PolicyPrincipal {
        user_id: uid.clone(),
        account_role: AccountRole::User,
        account_status: AccountStatus::Active,
    };

    let dev_before = srv
        .key_vault
        .find_device_key(&DeviceId::new("dev_alice_hw_01").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        dev_before.hardware_isolation_posture,
        HardwareIsolationPosture::SoftwareOnly
    );

    let denied_software = evaluate_policy(
        &principal,
        &EvaluationContext {
            now: srv.clock.now(),
            client_ip: Some("10.10.1.5".parse().unwrap()),
            device_id: Some(dev_before.device_id.clone()),
            device_status: Some(dev_before.status),
            device_posture: Some(dev_before.trust_posture),
            device_hardware_isolation: Some(dev_before.hardware_isolation_posture),
            mfa_verified_at: Some(srv.clock.now()),
            resource_tags: vec![],
        },
        PolicyAction::KeyUnwrapRead,
        &PolicyScope::Resource {
            workspace_id: ws.clone(),
            resource_id: res.clone(),
        },
        &role_bindings,
        &abac_rules,
    );
    assert!(matches!(denied_software, PolicyDecision::Deny { .. }));

    // Absent hardware posture (`None`) MUST also fail closed.
    let denied_none = evaluate_policy(
        &principal,
        &EvaluationContext {
            now: srv.clock.now(),
            client_ip: Some("10.10.1.5".parse().unwrap()),
            device_id: Some(dev_before.device_id.clone()),
            device_status: Some(dev_before.status),
            device_posture: Some(dev_before.trust_posture),
            device_hardware_isolation: None,
            mfa_verified_at: Some(srv.clock.now()),
            resource_tags: vec![],
        },
        PolicyAction::KeyUnwrapRead,
        &PolicyScope::Resource {
            workspace_id: ws.clone(),
            resource_id: res.clone(),
        },
        &role_bindings,
        &abac_rules,
    );
    assert!(matches!(denied_none, PolicyDecision::Deny { .. }));

    // 5. Admin updates hardware isolation posture -> succeeds, persists, and emits audit event.
    let elevate_resp = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_alice_hw_01/hardware-posture"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "hardware_isolation_posture": "windows_vbs_enclave",
            "attestation_reference": "vbs-quote-sha256-test"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(elevate_resp.status(), StatusCode::OK);
    let elevated_body: Value = elevate_resp.json().await.unwrap();
    assert_eq!(
        elevated_body["hardware_isolation_posture"],
        "windows_vbs_enclave"
    );

    // 6. Verify store persistence + GET /v1/devices + ABAC ALLOW on matching hardware posture.
    let dev_after = srv
        .key_vault
        .find_device_key(&DeviceId::new("dev_alice_hw_01").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        dev_after.hardware_isolation_posture,
        HardwareIsolationPosture::WindowsVbsEnclave
    );

    let allowed = evaluate_policy(
        &principal,
        &EvaluationContext {
            now: srv.clock.now(),
            client_ip: Some("10.10.1.5".parse().unwrap()),
            device_id: Some(dev_after.device_id.clone()),
            device_status: Some(dev_after.status),
            device_posture: Some(dev_after.trust_posture),
            device_hardware_isolation: Some(dev_after.hardware_isolation_posture),
            mfa_verified_at: Some(srv.clock.now()),
            resource_tags: vec![],
        },
        PolicyAction::KeyUnwrapRead,
        &PolicyScope::Resource {
            workspace_id: ws.clone(),
            resource_id: res.clone(),
        },
        &role_bindings,
        &abac_rules,
    );
    assert!(matches!(allowed, PolicyDecision::Allow { .. }));

    // Non-matching posture (`linux_kernel_hardened`) MUST still be denied by this rule.
    let denied_non_matching = evaluate_policy(
        &principal,
        &EvaluationContext {
            now: srv.clock.now(),
            client_ip: Some("10.10.1.5".parse().unwrap()),
            device_id: Some(dev_after.device_id.clone()),
            device_status: Some(dev_after.status),
            device_posture: Some(dev_after.trust_posture),
            device_hardware_isolation: Some(HardwareIsolationPosture::LinuxKernelHardened),
            mfa_verified_at: Some(srv.clock.now()),
            resource_tags: vec![],
        },
        PolicyAction::KeyUnwrapRead,
        &PolicyScope::Resource {
            workspace_id: ws,
            resource_id: res,
        },
        &role_bindings,
        &abac_rules,
    );
    assert!(matches!(denied_non_matching, PolicyDecision::Deny { .. }));

    // 7. Verify tamper-evident audit log captured `device_hardware_posture_update`.
    let entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    assert_eq!(verify_audit_chain(&entries), Ok(()));
    assert!(entries.iter().any(|entry| {
        entry.action == "device_hardware_posture_update"
            && entry.metadata_json["hardware_isolation_posture"] == "windows_vbs_enclave"
            && entry.metadata_json["attestation_reference"] == "vbs-quote-sha256-test"
    }));
}

#[tokio::test]
async fn live_http_envelope_retrieve_gated_by_hardware_isolation_posture_and_negative_checks() {
    let srv = PolicyVaultTestServer::spawn().await;
    let (_admin_uid, admin_access, admin_step_up) = srv
        .provision_actor_with_step_up("hw_live_admin@veil.test", "HwLiveAdmin!2026", true)
        .await;
    let (alice_uid, alice_access, alice_step_up) = srv
        .provision_actor_with_step_up("hw_live_alice@veil.test", "HwLiveAlice!2026", false)
        .await;

    let alice_pk_b64 = valid_x25519_b64(51);
    let alice_revoked_pk_b64 = valid_x25519_b64(52);

    // Enroll active device + second device to revoke later.
    for (dev_id, pk_b64) in [
        ("dev_alice_live_01", &alice_pk_b64),
        ("dev_alice_live_revoked", &alice_revoked_pk_b64),
    ] {
        let resp = srv
            .client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(&alice_access)
            .header(STEP_UP_HEADER, &alice_step_up)
            .json(&json!({
                "device_id": dev_id,
                "public_key_b64": pk_b64,
                "label": dev_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Revoke the second device so we can test 409 DEVICE_KEY_REVOKED on hardware-posture update.
    let revoke_resp = srv
        .client
        .post(srv.url("/v1/devices/dev_alice_live_revoked/revoke"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    // Assign Alice Owner role on ws_hw_live so she can create a wrapped resource envelope before
    // we add the strict HardwareIsolationIn rule.
    let role_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_hw_live/roles"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "user_id": alice_uid,
            "role": "owner"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(role_resp.status(), StatusCode::CREATED);

    // Create an opaque resource + wrapped envelope for Alice's active device.
    let create_resp = srv
        .client
        .post(srv.url("/v1/workspaces/ws_hw_live/resources/res_hw_live_01/envelopes"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "current_blob_id": "blob_hw_live_v1",
            "key_version": 1,
            "classification_tags": ["tier:enclave-only"],
            "device_id": "dev_alice_live_01",
            "envelopes": [{
                "recipient_user_id": alice_uid,
                "recipient_device_id": "dev_alice_live_01",
                "key_version": 1,
                "wrap_algorithm": KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm.as_str(),
                "payload_cipher_suite": CipherSuite::Aes256Gcm.as_str(),
                "ephemeral_public_key_b64": valid_x25519_b64(61),
                "nonce_b64": BASE64_STANDARD.encode([0xA5u8; 12]),
                "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode([0x7Eu8; 32]),
                "integrity_tag_b64": BASE64_STANDARD.encode([0x33u8; 16]),
                "aad_context_b64": BASE64_STANDARD.encode(b"ws_hw_live:res_hw_live_01:v1")
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // Add ABAC allow rule requiring `windows_vbs_enclave`.
    let abac_rule_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_hw_live/rules"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "effect": "allow",
            "priority": 100,
            "condition": {
                "type": "hardware_isolation_in",
                "postures": ["windows_vbs_enclave"]
            },
            "capabilities": {
                "access_mode": "editable",
                "watermark_required": true
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(abac_rule_resp.status(), StatusCode::CREATED);

    // While device is `software_only`, both exchange session negotiation and direct
    // POST /v1/keys/envelopes/retrieve MUST fail closed with 403 Forbidden.
    let denied_exch = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "workspace_id": "ws_hw_live",
            "resource_id": "res_hw_live_01",
            "device_id": "dev_alice_live_01",
            "access_mode": "editable"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_exch.status(), StatusCode::FORBIDDEN);

    let denied_retrieve = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "workspace_id": "ws_hw_live",
            "resource_id": "res_hw_live_01",
            "device_id": "dev_alice_live_01",
            "exchange_session_id": Uuid::new_v4(),
            "retrieval_nonce": "placeholder-nonce",
            "access_mode": "editable"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_retrieve.status(), StatusCode::FORBIDDEN);

    // Negative tests on PUT /v1/admin/devices/{device_id}/hardware-posture:
    // 1) Non-admin -> 403
    let non_admin_resp = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_alice_live_01/hardware-posture"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "hardware_isolation_posture": "windows_vbs_enclave"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(non_admin_resp.status(), StatusCode::FORBIDDEN);

    // 2) Admin missing TOTP step-up header -> 403
    let missing_step_up_resp = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_alice_live_01/hardware-posture"))
        .bearer_auth(&admin_access)
        .json(&json!({
            "hardware_isolation_posture": "windows_vbs_enclave"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_step_up_resp.status(), StatusCode::FORBIDDEN);

    // 3) Unknown device -> 404
    let unknown_dev_resp = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_does_not_exist/hardware-posture"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "hardware_isolation_posture": "windows_vbs_enclave"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_dev_resp.status(), StatusCode::NOT_FOUND);

    // 4) Revoked device -> 409 DEVICE_KEY_REVOKED
    let revoked_dev_resp = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_alice_live_revoked/hardware-posture"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "hardware_isolation_posture": "windows_vbs_enclave"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_dev_resp.status(), StatusCode::CONFLICT);
    let revoked_body: Value = revoked_dev_resp.json().await.unwrap();
    assert_eq!(revoked_body["error"]["code"], "DEVICE_KEY_REVOKED");

    // Elevate active device posture to `windows_vbs_enclave` as admin with TOTP step-up.
    let elevate_resp = srv
        .client
        .put(srv.url("/v1/admin/devices/dev_alice_live_01/hardware-posture"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "hardware_isolation_posture": "windows_vbs_enclave",
            "attestation_reference": "vbs-live-quote-01"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(elevate_resp.status(), StatusCode::OK);

    // Verify GET /v1/devices reflects updated `hardware_isolation_posture`.
    let devices_resp = srv
        .client
        .get(srv.url("/v1/devices"))
        .bearer_auth(&alice_access)
        .send()
        .await
        .unwrap();
    assert_eq!(devices_resp.status(), StatusCode::OK);
    let devices_body: Value = devices_resp.json().await.unwrap();
    let active_device = devices_body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == "dev_alice_live_01")
        .expect("dev_alice_live_01 in GET /v1/devices");
    assert_eq!(
        active_device["hardware_isolation_posture"],
        "windows_vbs_enclave"
    );

    // Verify GET /v1/users/{user_id}/devices/public-keys reflects updated `hardware_isolation_posture`.
    let pubkeys_resp = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{alice_uid}/devices/public-keys?device_id=dev_alice_live_01&workspace_id=ws_hw_live"
        )))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(pubkeys_resp.status(), StatusCode::OK);
    let pubkeys_body: Value = pubkeys_resp.json().await.unwrap();
    let pk_item = pubkeys_body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == "dev_alice_live_01")
        .expect("dev_alice_live_01 in public-keys");
    assert_eq!(pk_item["hardware_isolation_posture"], "windows_vbs_enclave");

    // Now negotiate ephemeral exchange session and retrieve wrapped envelope via live HTTP -> 200 OK!
    let exch_resp = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "workspace_id": "ws_hw_live",
            "resource_id": "res_hw_live_01",
            "device_id": "dev_alice_live_01",
            "access_mode": "editable"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exch_resp.status(), StatusCode::CREATED);
    let exch_body: Value = exch_resp.json().await.unwrap();

    let retrieve_resp = srv
        .client
        .post(srv.url("/v1/keys/envelopes/retrieve"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "workspace_id": "ws_hw_live",
            "resource_id": "res_hw_live_01",
            "device_id": "dev_alice_live_01",
            "exchange_session_id": exch_body["exchange_session_id"],
            "retrieval_nonce": exch_body["retrieval_nonce"],
            "access_mode": "editable"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(retrieve_resp.status(), StatusCode::OK);
    let retrieve_body: Value = retrieve_resp.json().await.unwrap();
    assert_eq!(retrieve_body["current_key_version"], 1);
    assert_eq!(retrieve_body["envelopes"].as_array().unwrap().len(), 1);

    // Verify policy-evaluation audit log entries include `device_hardware_isolation` metadata
    // alongside `device_posture` for both deny and allow decisions.
    let audit_events = srv.audit_store.list_audit_entries(None).await.unwrap();
    assert_eq!(verify_audit_chain(&audit_events), Ok(()));
    assert!(
        audit_events.iter().any(|e| {
            e.decision == "deny" && e.metadata_json["device_hardware_isolation"] == "software_only"
        }),
        "expected policy denial audit entry with device_hardware_isolation=software_only"
    );
    assert!(
        audit_events.iter().any(|e| {
            e.decision == "allow"
                && e.reason_code == "POLICY_ALLOW"
                && e.metadata_json["device_hardware_isolation"] == "windows_vbs_enclave"
        }),
        "expected policy allow audit entry with device_hardware_isolation=windows_vbs_enclave"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
#[allow(clippy::too_many_lines)]
async fn postgres_migration_0005_and_workspace_wrapped_dek_store_parity() {
    use veil_core::{LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, WORKSPACE_MANIFEST_RESOURCE_ID};
    use veil_server::{
        DevicePublicKeyAlgorithm, DevicePublicKeyRecord, IdentityStore as _, PostgresIdentityStore,
        PostgresKeyVaultStore, WorkspaceWrappedDekRecord,
    };

    let db_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .expect("VEIL_TEST_DATABASE_URL must be set for ignored Postgres integration test");
    let pool = sqlx::PgPool::connect(&db_url).await.unwrap();

    let id_store = PostgresIdentityStore::new(pool.clone());
    id_store.migrate().await.unwrap();
    // Re-running migrate() must be strictly idempotent.
    id_store.migrate().await.unwrap();

    let vault = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
    let now = Utc::now();
    let suffix = Uuid::new_v4().simple().to_string();
    let user_id = UserId::new(format!("usr_pg_{suffix}")).unwrap();
    let device_id = DeviceId::new(format!("dev_pg_{suffix}")).unwrap();
    let ws_id = WorkspaceId::new(format!("ws_pg_{suffix}")).unwrap();
    let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let legacy_manifest_res = ResourceId::new(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let doc_res = ResourceId::new(format!("res_doc_{suffix}")).unwrap();

    id_store
        .create_account(veil_server::store::AccountRecord {
            user_id: user_id.clone(),
            username: format!("pguser_{suffix}"),
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
            role: AccountRole::User,
            status: AccountStatus::Active,
            status_changed_at: None,
            credentials_version: 1,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let policy_pg = veil_server::store::PostgresPolicyStore::new(pool.clone());
    policy_pg
        .upsert_role_assignment(veil_server::WorkspaceRoleAssignment {
            workspace_id: ws_id.clone(),
            resource_id: None,
            user_id: user_id.clone(),
            role: WorkspaceRole::Owner,
            granted_by: user_id.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    let sk = StaticSecret::from([0x23; 32]);
    let pk = *DalekPublicKey::from(&sk).as_bytes();
    vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: device_id.clone(),
            user_id: user_id.clone(),
            public_key_x25519: pk,
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: Some("pg-test".to_owned()),
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    // Uninitialized workspace fails closed on create_resource_with_workspace_wrapped_dek.
    assert_eq!(
        vault
            .find_workspace_current_wk_version(&ws_id)
            .await
            .unwrap(),
        None
    );
    let make_dek = |key_ver: u32, wk_ver: u32| WorkspaceWrappedDekRecord {
        wrapped_dek_id: Uuid::new_v4(),
        workspace_id: ws_id.clone(),
        resource_id: doc_res.clone(),
        key_version: key_ver,
        wk_version: wk_ver,
        wrap_algorithm: CipherSuite::Aes256Gcm,
        payload_cipher_suite: CipherSuite::ChaCha20Poly1305,
        nonce: [0x11; 12],
        wrapped_dek_ciphertext: vec![0x22; 32],
        integrity_tag: [0x33; 16],
        aad_context: b"pg-aad".to_vec(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    let doc_record = OpaqueResourceRecord {
        workspace_id: ws_id.clone(),
        resource_id: doc_res.clone(),
        current_blob_id: BlobId::new("blob_pg_doc_v1").unwrap(),
        current_key_version: 1,
        classification_tags: vec!["tier:team".to_owned()],
        created_by: user_id.clone(),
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
    assert!(matches!(
        vault
            .create_resource_with_workspace_wrapped_dek(
                doc_record.clone(),
                make_dek(1, 1),
                false,
                true,
            )
            .await,
        Err(ServerError::Conflict {
            code: "WORKSPACE_KEY_NOT_INITIALIZED",
            ..
        })
    ));

    // Create workspace manifest v1 and verify manifest alias exclusivity.
    let manifest_env = WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: ws_id.clone(),
        resource_id: manifest_res.clone(),
        recipient_user_id: user_id.clone(),
        recipient_device_id: device_id.clone(),
        key_version: 1,
        wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: pk,
        kem_ciphertext: None,
        nonce: [0x44; 12],
        wrapped_key_ciphertext: vec![0x55; 32],
        integrity_tag: [0x66; 16],
        aad_context: b"manifest-v1".to_vec(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    let manifest_record = OpaqueResourceRecord {
        workspace_id: ws_id.clone(),
        resource_id: manifest_res.clone(),
        current_blob_id: BlobId::new("blob_pg_manifest_v1").unwrap(),
        current_key_version: 1,
        classification_tags: Vec::new(),
        created_by: user_id.clone(),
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
    vault
        .create_resource_with_envelopes(manifest_record, vec![manifest_env])
        .await
        .unwrap();
    assert_eq!(
        vault
            .find_workspace_current_wk_version(&ws_id)
            .await
            .unwrap(),
        Some(1)
    );

    let dup_legacy = OpaqueResourceRecord {
        workspace_id: ws_id.clone(),
        resource_id: legacy_manifest_res.clone(),
        current_blob_id: BlobId::new("blob_pg_manifest_dup").unwrap(),
        current_key_version: 1,
        classification_tags: Vec::new(),
        created_by: user_id.clone(),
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
    assert!(matches!(
        vault.create_opaque_resource(dup_legacy).await,
        Err(ServerError::Conflict {
            code: "WORKSPACE_MANIFEST_ALREADY_EXISTS",
            ..
        })
    ));

    // When require_pq_hybrid_wkek=true, classical manifest v1 rejects team-pool writes fail-closed.
    assert!(matches!(
        vault
            .create_resource_with_workspace_wrapped_dek(
                doc_record.clone(),
                make_dek(1, 1),
                true,
                true,
            )
            .await,
        Err(ServerError::BadRequest {
            code: "PQ_HYBRID_KEM_REQUIRED",
            ..
        })
    ));

    // Create team-pool doc with wk_version=1, verify find/list and share conflict guard.
    let (_, persisted_dek) = vault
        .create_resource_with_workspace_wrapped_dek(doc_record, make_dek(1, 1), false, true)
        .await
        .unwrap();
    assert_eq!(persisted_dek.wk_version, 1);
    let found = vault
        .find_active_workspace_wrapped_dek(&ws_id, &doc_res, Some(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.wrapped_dek_id, persisted_dek.wrapped_dek_id);

    let conflict_env = WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: ws_id.clone(),
        resource_id: doc_res.clone(),
        recipient_user_id: user_id.clone(),
        recipient_device_id: device_id.clone(),
        key_version: 1,
        wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: pk,
        kem_ciphertext: None,
        nonce: [0x77; 12],
        wrapped_key_ciphertext: vec![0x88; 32],
        integrity_tag: [0x99; 16],
        aad_context: b"doc-share".to_vec(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    assert!(matches!(
        vault
            .store_wrapped_envelopes_batch(&ws_id, &doc_res, vec![conflict_env], true)
            .await,
        Err(ServerError::Conflict {
            code: "TEAM_POOL_RESOURCE_SHARE_CONFLICT",
            ..
        })
    ));

    // Grant `user_id` an active workspace-level owner role so atomic manifest rotation validates roster membership.
    let ws_policy = veil_server::PostgresPolicyStore::new(pool.clone());
    ws_policy
        .upsert_role_assignment(veil_server::WorkspaceRoleAssignment {
            workspace_id: ws_id.clone(),
            resource_id: None,
            user_id: user_id.clone(),
            role: WorkspaceRole::Owner,
            granted_by: user_id.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    // Rotate manifest WKEK v1 -> v2 (strict +1 step), reject stale wk_version=1 on doc rotate,
    // succeed with wk_version=2, and verify emergency revoke_resource_envelopes revokes active WWD.
    let manifest_env_v2 = WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: ws_id.clone(),
        resource_id: manifest_res.clone(),
        recipient_user_id: user_id.clone(),
        recipient_device_id: device_id.clone(),
        key_version: 2,
        wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: pk,
        kem_ciphertext: None,
        nonce: [0x45; 12],
        wrapped_key_ciphertext: vec![0x56; 32],
        integrity_tag: [0x67; 16],
        aad_context: b"manifest-v2".to_vec(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    vault
        .rotate_resource_keys(
            &ws_id,
            &manifest_res,
            BlobId::new("blob_pg_manifest_v2").unwrap(),
            2,
            Some(1),
            vec![manifest_env_v2],
            false,
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        vault
            .find_workspace_current_wk_version(&ws_id)
            .await
            .unwrap(),
        Some(2)
    );

    // Reject revoked status on new workspace_wrapped_dek writes.
    let mut revoked_dek = make_dek(2, 2);
    revoked_dek.status = WrappedEnvelopeStatus::Revoked;
    revoked_dek.revoked_at = Some(now);
    assert!(matches!(
        vault
            .rotate_resource_workspace_wrapped_dek(
                &ws_id,
                &doc_res,
                BlobId::new("blob_pg_doc_v2_rev").unwrap(),
                2,
                Some(1),
                false,
                false,
                true,
                revoked_dek,
                now,
            )
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_WORKSPACE_WRAPPED_DEK",
            ..
        })
    ));

    // Reject classical WKEK when require_pq_hybrid_wkek=true on rotation too.
    assert!(matches!(
        vault
            .rotate_resource_workspace_wrapped_dek(
                &ws_id,
                &doc_res,
                BlobId::new("blob_pg_doc_v2_pq_req").unwrap(),
                2,
                Some(1),
                true,
                true,
                true,
                make_dek(2, 2),
                now,
            )
            .await,
        Err(ServerError::BadRequest {
            code: "PQ_HYBRID_KEM_REQUIRED",
            ..
        })
    ));

    // Reject stale wk_version=1 (even with require_existing_team_pool=true, returns 409 not 403!).
    assert!(matches!(
        vault
            .rotate_resource_workspace_wrapped_dek(
                &ws_id,
                &doc_res,
                BlobId::new("blob_pg_doc_v2").unwrap(),
                2,
                Some(1),
                true,
                false,
                true,
                make_dek(2, 1),
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "STALE_WORKSPACE_KEY_VERSION",
            ..
        })
    ));

    // Duplicate wrapped_dek_id PK collision maps to WRAPPED_DEK_ALREADY_EXISTS (parity with InMemory).
    let mut dup_pk_dek = make_dek(2, 2);
    dup_pk_dek.wrapped_dek_id = persisted_dek.wrapped_dek_id;
    assert!(matches!(
        vault
            .rotate_resource_workspace_wrapped_dek(
                &ws_id,
                &doc_res,
                BlobId::new("blob_pg_doc_v2_dup_pk").unwrap(),
                2,
                Some(1),
                false,
                false,
                true,
                dup_pk_dek,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "WRAPPED_DEK_ALREADY_EXISTS",
            ..
        })
    ));

    let rotated = vault
        .rotate_resource_workspace_wrapped_dek(
            &ws_id,
            &doc_res,
            BlobId::new("blob_pg_doc_v2").unwrap(),
            2,
            Some(1),
            true,
            false,
            true,
            make_dek(2, 2),
            now,
        )
        .await
        .unwrap();
    assert_eq!(rotated.resource.current_key_version, 2);
    assert_eq!(rotated.revoked_previous_workspace_wrapped_deks, 1);
    assert_eq!(
        vault
            .list_workspace_wrapped_deks(&ws_id, &doc_res, false)
            .await
            .unwrap()
            .len(),
        2
    );

    let revoked = vault
        .revoke_resource_envelopes(&ws_id, &doc_res, None, None, None, now)
        .await
        .unwrap();
    assert_eq!(revoked, 1);
    assert_eq!(
        vault
            .find_active_workspace_wrapped_dek(&ws_id, &doc_res, None)
            .await
            .unwrap(),
        None
    );

    // Even after emergency revoke_all, v2 remains a team-pool slot and rejects /share.
    let post_revoke_share = WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: ws_id.clone(),
        resource_id: doc_res.clone(),
        recipient_user_id: user_id.clone(),
        recipient_device_id: device_id.clone(),
        key_version: 2,
        wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: pk,
        kem_ciphertext: None,
        nonce: [0x78; 12],
        wrapped_key_ciphertext: vec![0x89; 32],
        integrity_tag: [0x9a; 16],
        aad_context: b"doc-post-revoke-share".to_vec(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    assert!(matches!(
        vault
            .store_wrapped_envelopes_batch(&ws_id, &doc_res, vec![post_revoke_share], true)
            .await,
        Err(ServerError::Conflict {
            code: "TEAM_POOL_RESOURCE_SHARE_CONFLICT",
            ..
        })
    ));

    // CONCURRENCY REGRESSION #1: Split-brain manifest creation race (`res_workspace_manifest`
    // vs `__workspace_manifest__`) across 10 synchronized Barrier(2) rounds on live PostgreSQL 16.
    // Strictly 1 succeeds, 1 receives `409 WORKSPACE_MANIFEST_ALREADY_EXISTS`, and COUNT(*) == 1!
    for round in 0..10u32 {
        let race_ws = WorkspaceId::new(format!("ws_pg_manifest_race_{suffix}_{round}")).unwrap();
        sqlx::query(
            "INSERT INTO workspace_roles (workspace_id, resource_id, user_id, role, granted_by, granted_at, revoked_at) \
             VALUES ($1, '', $2, 'owner', $2, $3, NULL) \
             ON CONFLICT (workspace_id, resource_id, user_id) DO UPDATE SET role = 'owner', revoked_at = NULL",
        )
        .bind(race_ws.as_str())
        .bind(user_id.as_str())
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));

        let spawn_manifest = |res_id: ResourceId, blob_suffix: &'static str| {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = race_ws.clone();
            let uid = user_id.clone();
            let did = device_id.clone();
            tokio::spawn(async move {
                let rec = OpaqueResourceRecord {
                    workspace_id: ws.clone(),
                    resource_id: res_id.clone(),
                    current_blob_id: BlobId::new(format!("blob_m_race_{blob_suffix}")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: uid.clone(),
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
                let env = WrappedKeyEnvelopeRecord {
                    envelope_id: Uuid::new_v4(),
                    workspace_id: ws,
                    resource_id: res_id,
                    recipient_user_id: uid,
                    recipient_device_id: did,
                    key_version: 1,
                    wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
                    payload_cipher_suite: CipherSuite::Aes256Gcm,
                    ephemeral_public_key: pk,
                    kem_ciphertext: None,
                    nonce: [0x11; 12],
                    wrapped_key_ciphertext: vec![0x22; 32],
                    integrity_tag: [0x33; 16],
                    aad_context: b"manifest-race".to_vec(),
                    status: WrappedEnvelopeStatus::Active,
                    created_at: now,
                    revoked_at: None,
                };
                b.wait().await;
                v.create_resource_with_envelopes(rec, vec![env]).await
            })
        };

        let t1 = spawn_manifest(manifest_res.clone(), "canonical");
        let t2 = spawn_manifest(legacy_manifest_res.clone(), "legacy");
        let (r1, r2) = tokio::join!(t1, t2);
        let (r1, r2) = (r1.unwrap(), r2.unwrap());

        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(
            ok_count, 1,
            "round {round}: strictly 1 manifest alias must succeed, got r1={r1:?}, r2={r2:?}"
        );
        let err = if let Err(e) = r1 { e } else { r2.unwrap_err() };
        assert!(
            matches!(
                err,
                ServerError::Conflict {
                    code: "WORKSPACE_MANIFEST_ALREADY_EXISTS",
                    ..
                }
            ),
            "round {round}: losing manifest alias must get WORKSPACE_MANIFEST_ALREADY_EXISTS, got {err:?}"
        );

        let manifest_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id IN ($2, $3)",
        )
        .bind(race_ws.as_str())
        .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
        .bind(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            manifest_count, 1,
            "round {round}: PostgreSQL must contain strictly 1 manifest row"
        );
    }

    // CONCURRENCY REGRESSION #2: Concurrent Owner (`expected_current_key_version=Some(1) -> v2 restricted`)
    // vs Editor (`expected_current_key_version=Some(1), require_existing_team_pool=true -> v3 workspace_wrapped_dek`)
    // across 10 synchronized Barrier(2) rounds on live PostgreSQL 16.
    // Strictly 1 succeeds, losing request receives 409 KEY_VERSION_CONFLICT or 403 ROLE_INSUFFICIENT,
    // and Editor NEVER overwrites a restricted document!
    for round in 0..10u32 {
        let race_doc = ResourceId::new(format!("res_cas_race_{suffix}_{round}")).unwrap();
        let initial_doc = OpaqueResourceRecord {
            workspace_id: ws_id.clone(),
            resource_id: race_doc.clone(),
            current_blob_id: BlobId::new(format!("blob_cas_v1_{round}")).unwrap(),
            current_key_version: 1,
            classification_tags: vec![],
            created_by: user_id.clone(),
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
        let initial_wwd = WorkspaceWrappedDekRecord {
            wrapped_dek_id: Uuid::new_v4(),
            workspace_id: ws_id.clone(),
            resource_id: race_doc.clone(),
            key_version: 1,
            wk_version: 2,
            wrap_algorithm: CipherSuite::Aes256Gcm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            nonce: [0x21; 12],
            wrapped_dek_ciphertext: vec![0x22; 32],
            integrity_tag: [0x23; 16],
            aad_context: b"cas-v1".to_vec(),
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        };
        vault
            .create_resource_with_workspace_wrapped_dek(initial_doc, initial_wwd, false, true)
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));

        let owner_task = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = ws_id.clone();
            let res = race_doc.clone();
            let uid = user_id.clone();
            let did = device_id.clone();
            tokio::spawn(async move {
                let restricted_env = WrappedKeyEnvelopeRecord {
                    envelope_id: Uuid::new_v4(),
                    workspace_id: ws.clone(),
                    resource_id: res.clone(),
                    recipient_user_id: uid,
                    recipient_device_id: did,
                    key_version: 2,
                    wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
                    payload_cipher_suite: CipherSuite::Aes256Gcm,
                    ephemeral_public_key: pk,
                    kem_ciphertext: None,
                    nonce: [0x31; 12],
                    wrapped_key_ciphertext: vec![0x32; 32],
                    integrity_tag: [0x33; 16],
                    aad_context: b"owner-restrict-v2".to_vec(),
                    status: WrappedEnvelopeStatus::Active,
                    created_at: now,
                    revoked_at: None,
                };
                b.wait().await;
                v.rotate_resource_keys(
                    &ws,
                    &res,
                    BlobId::new(format!("blob_cas_v2_owner_{round}")).unwrap(),
                    2,
                    Some(1),
                    vec![restricted_env],
                    false,
                    now,
                )
                .await
            })
        };

        let editor_task = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = ws_id.clone();
            let res = race_doc.clone();
            tokio::spawn(async move {
                let editor_wwd = WorkspaceWrappedDekRecord {
                    wrapped_dek_id: Uuid::new_v4(),
                    workspace_id: ws.clone(),
                    resource_id: res.clone(),
                    key_version: 2,
                    wk_version: 2,
                    wrap_algorithm: CipherSuite::Aes256Gcm,
                    payload_cipher_suite: CipherSuite::Aes256Gcm,
                    nonce: [0x41; 12],
                    wrapped_dek_ciphertext: vec![0x42; 32],
                    integrity_tag: [0x43; 16],
                    aad_context: b"editor-lazy-v2".to_vec(),
                    status: WrappedEnvelopeStatus::Active,
                    created_at: now,
                    revoked_at: None,
                };
                b.wait().await;
                v.rotate_resource_workspace_wrapped_dek(
                    &ws,
                    &res,
                    BlobId::new(format!("blob_cas_v2_editor_{round}")).unwrap(),
                    2,
                    Some(1),
                    true,
                    false,
                    true,
                    editor_wwd,
                    now,
                )
                .await
            })
        };

        let (owner_res, editor_res) = tokio::join!(owner_task, editor_task);
        let (owner_res, editor_res) = (owner_res.unwrap(), editor_res.unwrap());
        let ok_count = usize::from(owner_res.is_ok()) + usize::from(editor_res.is_ok());
        assert_eq!(
            ok_count, 1,
            "round {round}: strictly 1 concurrent rotation must succeed, got owner={owner_res:?}, editor={editor_res:?}"
        );

        let final_doc = vault
            .find_opaque_resource(&ws_id, &race_doc)
            .await
            .unwrap()
            .unwrap();
        if owner_res.is_ok() {
            assert_eq!(final_doc.current_key_version, 2);
            assert_eq!(
                final_doc.current_blob_id.as_str(),
                format!("blob_cas_v2_owner_{round}")
            );
            assert!(matches!(
                editor_res,
                Err(ServerError::PolicyDenied {
                    code: "ROLE_INSUFFICIENT",
                    ..
                } | ServerError::Conflict {
                    code: "KEY_VERSION_CONFLICT",
                    ..
                })
            ));
            assert_eq!(
                vault
                    .find_active_workspace_wrapped_dek(&ws_id, &race_doc, None)
                    .await
                    .unwrap(),
                None,
                "round {round}: Editor MUST NEVER overwrite Owner's restricted doc"
            );
            assert_eq!(
                vault
                    .list_wrapped_envelopes(&ws_id, &race_doc, None, true)
                    .await
                    .unwrap()
                    .len(),
                1
            );
        } else {
            assert_eq!(final_doc.current_key_version, 2);
            assert_eq!(
                final_doc.current_blob_id.as_str(),
                format!("blob_cas_v2_editor_{round}")
            );
            assert!(matches!(
                owner_res,
                Err(ServerError::Conflict {
                    code: "KEY_VERSION_CONFLICT",
                    ..
                })
            ));
            // Now restrict the doc as Owner (v2 -> v3) and confirm Editor WITHOUT expected_current_key_version
            // is STILL blocked by `require_existing_team_pool = true` with 403 ROLE_INSUFFICIENT!
            let restrict_v3_env = WrappedKeyEnvelopeRecord {
                envelope_id: Uuid::new_v4(),
                workspace_id: ws_id.clone(),
                resource_id: race_doc.clone(),
                recipient_user_id: user_id.clone(),
                recipient_device_id: device_id.clone(),
                key_version: 3,
                wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                ephemeral_public_key: pk,
                kem_ciphertext: None,
                nonce: [0x51; 12],
                wrapped_key_ciphertext: vec![0x52; 32],
                integrity_tag: [0x53; 16],
                aad_context: b"owner-restrict-v3".to_vec(),
                status: WrappedEnvelopeStatus::Active,
                created_at: now,
                revoked_at: None,
            };
            vault
                .rotate_resource_keys(
                    &ws_id,
                    &race_doc,
                    BlobId::new(format!("blob_cas_v3_owner_{round}")).unwrap(),
                    3,
                    Some(2),
                    vec![restrict_v3_env],
                    false,
                    now,
                )
                .await
                .unwrap();

            let editor_no_cas = WorkspaceWrappedDekRecord {
                wrapped_dek_id: Uuid::new_v4(),
                workspace_id: ws_id.clone(),
                resource_id: race_doc.clone(),
                key_version: 4,
                wk_version: 2,
                wrap_algorithm: CipherSuite::Aes256Gcm,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                nonce: [0x61; 12],
                wrapped_dek_ciphertext: vec![0x62; 32],
                integrity_tag: [0x63; 16],
                aad_context: b"editor-blocked-v4".to_vec(),
                status: WrappedEnvelopeStatus::Active,
                created_at: now,
                revoked_at: None,
            };
            assert!(matches!(
                vault
                    .rotate_resource_workspace_wrapped_dek(
                        &ws_id,
                        &race_doc,
                        BlobId::new(format!("blob_cas_v4_editor_{round}")).unwrap(),
                        4,
                        None,
                        true,
                        false,
                        true,
                        editor_no_cas,
                        now,
                    )
                    .await,
                Err(ServerError::PolicyDenied {
                    code: "ROLE_INSUFFICIENT",
                    ..
                })
            ));
        }
    }

    // [Item 4 & Item 5] Verify Postgres `pg_insert_envelope_tx` distinguishes:
    // - `ENVELOPE_ALREADY_EXISTS` on duplicate `envelope_id` PK (including across rotate_resource_keys)
    // - `ENVELOPE_VERSION_CONFLICT` on active slot collision
    // - `ENVELOPE_REVOKED_AT_VERSION` on revoked slot collision
    let pg_dup_res = ResourceId::new("res_pg_env_parity").unwrap();
    let pg_res_rec = OpaqueResourceRecord {
        workspace_id: ws_id.clone(),
        resource_id: pg_dup_res.clone(),
        current_blob_id: BlobId::new("blob_pg_dup_v1").unwrap(),
        current_key_version: 1,
        classification_tags: vec![],
        created_by: user_id.clone(),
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
    let dev2_id = DeviceId::new(format!("dev_pg_parity_2_{suffix}")).unwrap();
    vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev2_id.clone(),
            user_id: user_id.clone(),
            public_key_x25519: pk,
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: Some("PG Parity Device 2".to_owned()),
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let env_v1_id = Uuid::new_v4();
    let env_v1 = WrappedKeyEnvelopeRecord {
        envelope_id: env_v1_id,
        workspace_id: ws_id.clone(),
        resource_id: pg_dup_res.clone(),
        recipient_user_id: user_id.clone(),
        recipient_device_id: device_id.clone(),
        key_version: 1,
        wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: pk,
        kem_ciphertext: None,
        nonce: [0x71; 12],
        wrapped_key_ciphertext: vec![0x72; 32],
        integrity_tag: [0x73; 16],
        aad_context: b"pg-dup-v1".to_vec(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    vault
        .create_resource_with_envelopes(pg_res_rec, vec![env_v1.clone()])
        .await
        .unwrap();

    // Active slot collision -> ENVELOPE_VERSION_CONFLICT
    let mut active_slot_dup = env_v1.clone();
    active_slot_dup.envelope_id = Uuid::new_v4();
    assert!(matches!(
        vault.store_wrapped_envelope(active_slot_dup).await,
        Err(ServerError::Conflict {
            code: "ENVELOPE_VERSION_CONFLICT",
            ..
        })
    ));

    // PK collision on a DIFFERENT device slot -> ENVELOPE_ALREADY_EXISTS
    let mut pk_dup = env_v1.clone();
    pk_dup.recipient_device_id = dev2_id.clone();
    assert!(matches!(
        vault.store_wrapped_envelope(pk_dup).await,
        Err(ServerError::Conflict {
            code: "ENVELOPE_ALREADY_EXISTS",
            ..
        })
    ));

    // Revoke v1 envelope on dev1 -> re-inserting at v1 returns ENVELOPE_REVOKED_AT_VERSION
    vault
        .revoke_resource_envelopes(&ws_id, &pg_dup_res, None, Some(&device_id), Some(1), now)
        .await
        .unwrap();
    let mut revoked_slot_dup = env_v1.clone();
    revoked_slot_dup.envelope_id = Uuid::new_v4();
    assert!(matches!(
        vault.store_wrapped_envelope(revoked_slot_dup).await,
        Err(ServerError::Conflict {
            code: "ENVELOPE_REVOKED_AT_VERSION",
            ..
        })
    ));

    // rotate_resource_keys with colliding envelope_id -> ENVELOPE_ALREADY_EXISTS
    let mut rot_pk_dup = env_v1.clone();
    rot_pk_dup.key_version = 2;
    assert!(matches!(
        vault
            .rotate_resource_keys(
                &ws_id,
                &pg_dup_res,
                BlobId::new("blob_pg_dup_v2").unwrap(),
                2,
                Some(1),
                vec![rot_pk_dup],
                false,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "ENVELOPE_ALREADY_EXISTS",
            ..
        })
    ));

    // [Item 3] PostgresPolicyStore::revoke_role_assignment(resource_id = None) cascade-revokes resource roles!
    let policy = veil_server::PostgresPolicyStore::new(pool.clone());
    let cascade_ws = WorkspaceId::new(format!("ws_pg_cascade_revoke_{suffix}")).unwrap();
    policy
        .upsert_role_assignment(veil_server::WorkspaceRoleAssignment {
            workspace_id: cascade_ws.clone(),
            resource_id: None,
            user_id: user_id.clone(),
            role: WorkspaceRole::Editor,
            granted_by: user_id.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    policy
        .upsert_role_assignment(veil_server::WorkspaceRoleAssignment {
            workspace_id: cascade_ws.clone(),
            resource_id: Some(ResourceId::new("res_pg_child").unwrap()),
            user_id: user_id.clone(),
            role: WorkspaceRole::Owner,
            granted_by: user_id.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    assert!(
        policy
            .revoke_workspace_level_role_only(&cascade_ws, &user_id, now)
            .await
            .unwrap()
    );
    let remaining_after_ws_only = policy
        .list_user_role_assignments(&cascade_ws, &user_id)
        .await
        .unwrap();
    assert_eq!(
        remaining_after_ws_only.len(),
        1,
        "workspace-only revocation MUST preserve resource-scoped roles"
    );
    assert_eq!(
        remaining_after_ws_only[0]
            .resource_id
            .as_ref()
            .map(ResourceId::as_str),
        Some("res_pg_child")
    );
    // Re-grant workspace role and confirm full revocation cascades to all resource-scoped roles.
    policy
        .upsert_role_assignment(veil_server::WorkspaceRoleAssignment {
            workspace_id: cascade_ws.clone(),
            resource_id: None,
            user_id: user_id.clone(),
            role: WorkspaceRole::Editor,
            granted_by: user_id.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    assert!(
        policy
            .revoke_role_assignment(&cascade_ws, None, &user_id, now)
            .await
            .unwrap()
    );
    assert!(
        policy
            .list_user_role_assignments(&cascade_ws, &user_id)
            .await
            .unwrap()
            .is_empty(),
        "Postgres workspace-level role revocation MUST cascade-revoke all resource-scoped roles"
    );

    // [Item 8] Migration 0006 DB CHECK constraint rejects manifest resource_id in workspace_wrapped_deks!
    let manifest_check_err = sqlx::query(
        "INSERT INTO workspace_wrapped_deks \
         (wrapped_dek_id, workspace_id, resource_id, key_version, wk_version, \
          wrap_algorithm, payload_cipher_suite, nonce, wrapped_dek_ciphertext, \
          integrity_tag, aad_context, status, created_at, revoked_at) \
         VALUES ($1, $2, $3, 1, 1, 'aes-256-gcm', 'aes-256-gcm', $4, $5, $6, $7, 'active', $8, NULL)",
    )
    .bind(Uuid::new_v4())
    .bind(ws_id.as_str())
    .bind(WORKSPACE_MANIFEST_RESOURCE_ID)
    .bind([0x11u8; 12].as_slice())
    .bind(vec![0x22u8; 32])
    .bind([0x33u8; 16].as_slice())
    .bind(b"manifest-check".as_slice())
    .bind(now)
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        manifest_check_err
            .to_string()
            .contains("chk_workspace_wrapped_deks_non_manifest_resource"),
        "expected migration 0006 CHECK violation, got: {manifest_check_err}"
    );

    // [M6 / Issue #114] Live PostgreSQL 16 Migration 0007 + PostgresKeyVaultStore Hybrid PQ KEM parity!
    {
        use veil_core::crypto::{
            EnvelopeScope, HybridClientKeyPair, KEY_ENVELOPE_VERSION, ML_KEM_768_CIPHERTEXT_LEN,
            ML_KEM_768_PUBLIC_KEY_LEN, MemoryLockPolicy, WrapOptions, WrappedKeyEnvelope,
            generate_symmetric_key, unwrap_key_hybrid, wrap_key_hybrid_with_options,
        };

        let pq_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let pq_dev_id = DeviceId::new(format!("dev_pg_pq_{suffix}")).unwrap();
        let persisted_pq_dev = vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: pq_dev_id.clone(),
                user_id: user_id.clone(),
                public_key_x25519: *pq_kp.public_key().x25519.as_bytes(),
                public_key_mlkem768: Some(pq_kp.public_key().ml_kem_768.as_bytes().to_vec()),
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: Some("PG Hybrid PQ Device".to_owned()),
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
        assert_eq!(
            persisted_pq_dev.algorithm,
            DevicePublicKeyAlgorithm::X25519MlKem768
        );
        assert_eq!(
            persisted_pq_dev.public_key_mlkem768.as_deref(),
            Some(pq_kp.public_key().ml_kem_768.as_bytes().as_slice())
        );

        let fetched_pq_dev = vault
            .find_device_key(&pq_dev_id)
            .await
            .unwrap()
            .expect("hybrid device must be retrievable from Postgres");
        assert_eq!(fetched_pq_dev, persisted_pq_dev);

        let pq_res_id = ResourceId::new(format!("res_pg_pq_{suffix}")).unwrap();
        let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let aad = format!(
            "{}:{}:{}:v1",
            ws_id.as_str(),
            pq_res_id.as_str(),
            pq_dev_id.as_str()
        );
        let wrapped = wrap_key_hybrid_with_options(
            &dek,
            pq_kp.public_key(),
            WrapOptions {
                algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
                scope: EnvelopeScope::File,
                key_version: 1,
                aad: aad.as_bytes(),
                lock_policy: Some(MemoryLockPolicy::BestEffort),
            },
        )
        .unwrap();
        let (ct_body, tag_slice) = wrapped.wrapped_key_ciphertext.split_at(32);

        let pq_env = WrappedKeyEnvelopeRecord {
            envelope_id: Uuid::new_v4(),
            workspace_id: ws_id.clone(),
            resource_id: pq_res_id.clone(),
            recipient_user_id: user_id.clone(),
            recipient_device_id: pq_dev_id.clone(),
            key_version: 1,
            wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            ephemeral_public_key: wrapped.ephemeral_public_key.as_slice().try_into().unwrap(),
            kem_ciphertext: wrapped.kem_ciphertext.clone(),
            nonce: wrapped.nonce.as_slice().try_into().unwrap(),
            wrapped_key_ciphertext: ct_body.to_vec(),
            integrity_tag: tag_slice.try_into().unwrap(),
            aad_context: aad.as_bytes().to_vec(),
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        };
        let hybrid_resource_record = OpaqueResourceRecord {
            workspace_id: ws_id.clone(),
            resource_id: pq_res_id.clone(),
            current_blob_id: BlobId::new("blob_pg_pq_v1").unwrap(),
            current_key_version: 1,
            classification_tags: vec!["tier:pq".to_owned()],
            created_by: user_id.clone(),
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
        vault
            .create_resource_with_envelopes(hybrid_resource_record, vec![pq_env])
            .await
            .unwrap();

        let listed = vault
            .list_wrapped_envelopes(&ws_id, &pq_res_id, Some(&user_id), true)
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].kem_ciphertext.as_ref().map(Vec::len),
            Some(ML_KEM_768_CIPHERTEXT_LEN)
        );

        let mut rebuilt_ct = listed[0].wrapped_key_ciphertext.clone();
        rebuilt_ct.extend_from_slice(&listed[0].integrity_tag);
        let rebuilt = WrappedKeyEnvelope {
            envelope_version: KEY_ENVELOPE_VERSION,
            algorithm: listed[0].wrap_algorithm,
            scope: EnvelopeScope::File,
            key_version: listed[0].key_version,
            ephemeral_public_key: listed[0].ephemeral_public_key.to_vec(),
            kem_ciphertext: listed[0].kem_ciphertext.clone(),
            nonce: listed[0].nonce.to_vec(),
            wrapped_key_ciphertext: rebuilt_ct,
        };
        let recovered = unwrap_key_hybrid(&rebuilt, &pq_kp, &listed[0].aad_context).unwrap();
        assert_eq!(recovered, dek);

        // Store-level anti-downgrade & device-mismatch parity on PostgresKeyVaultStore:
        let mut hybrid_for_classical = listed[0].clone();
        hybrid_for_classical.envelope_id = Uuid::new_v4();
        hybrid_for_classical.recipient_device_id = device_id.clone();
        assert!(matches!(
            vault.store_wrapped_envelope(hybrid_for_classical).await,
            Err(ServerError::BadRequest {
                code: "WRAP_ALGORITHM_DEVICE_MISMATCH",
                ..
            })
        ));

        let classical_for_hybrid = WrappedKeyEnvelopeRecord {
            envelope_id: Uuid::new_v4(),
            workspace_id: ws_id.clone(),
            resource_id: pq_res_id.clone(),
            recipient_user_id: user_id.clone(),
            recipient_device_id: pq_dev_id.clone(),
            key_version: 2,
            wrap_algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            ephemeral_public_key: pk,
            kem_ciphertext: None,
            nonce: [0x81; 12],
            wrapped_key_ciphertext: vec![0x82; 32],
            integrity_tag: [0x83; 16],
            aad_context: b"pg-downgrade".to_vec(),
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        };
        assert!(matches!(
            vault
                .rotate_resource_keys(
                    &ws_id,
                    &pq_res_id,
                    BlobId::new("blob_pg_pq_v2_downgrade").unwrap(),
                    2,
                    Some(1),
                    vec![classical_for_hybrid],
                    false,
                    now,
                )
                .await,
            Err(ServerError::BadRequest {
                code: "WRAP_ALGORITHM_DEVICE_MISMATCH",
                ..
            })
        ));

        // Migration 0007 PostgreSQL DB CHECK constraints verified directly at SQL layer:
        let bad_mlkem_len_err = sqlx::query(
            "INSERT INTO device_public_keys \
             (device_id, user_id, public_key_x25519, public_key_mlkem768, algorithm, trust_posture, \
              hardware_isolation_posture, label, status, enrolled_at, revoked_at) \
             VALUES ($1, $2, $3, $4, 'x25519-mlkem768', 'trusted', 'software_only', NULL, 'active', $5, NULL)",
        )
        .bind(format!("dev_pg_bad_len_{suffix}"))
        .bind(user_id.as_str())
        .bind(pk.as_slice())
        .bind(vec![0xAAu8; ML_KEM_768_PUBLIC_KEY_LEN - 1])
        .bind(now)
        .execute(&pool)
        .await
        .unwrap_err();
        assert!(
            bad_mlkem_len_err
                .to_string()
                .contains("chk_device_public_keys_mlkem768_len"),
            "expected chk_device_public_keys_mlkem768_len violation, got: {bad_mlkem_len_err}"
        );

        let bad_alg_consistency_err = sqlx::query(
            "INSERT INTO device_public_keys \
             (device_id, user_id, public_key_x25519, public_key_mlkem768, algorithm, trust_posture, \
              hardware_isolation_posture, label, status, enrolled_at, revoked_at) \
             VALUES ($1, $2, $3, NULL, 'x25519-mlkem768', 'trusted', 'software_only', NULL, 'active', $4, NULL)",
        )
        .bind(format!("dev_pg_bad_cons_{suffix}"))
        .bind(user_id.as_str())
        .bind(pk.as_slice())
        .bind(now)
        .execute(&pool)
        .await
        .unwrap_err();
        assert!(
            bad_alg_consistency_err
                .to_string()
                .contains("chk_device_public_keys_algorithm_mlkem768_consistency"),
            "expected chk_device_public_keys_algorithm_mlkem768_consistency violation, got: {bad_alg_consistency_err}"
        );

        let bad_kem_ct_len_err = sqlx::query(
            "INSERT INTO wrapped_key_envelopes \
             (envelope_id, workspace_id, resource_id, recipient_user_id, recipient_device_id, \
              key_version, wrap_algorithm, payload_cipher_suite, ephemeral_public_key, kem_ciphertext, \
              nonce, wrapped_key_ciphertext, integrity_tag, aad_context, status, created_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, 99, 'x25519-mlkem768-hkdf-sha256-aes-256-gcm', 'aes-256-gcm', \
                     $6, $7, $8, $9, $10, $11, 'active', $12, NULL)",
        )
        .bind(Uuid::new_v4())
        .bind(ws_id.as_str())
        .bind(pq_res_id.as_str())
        .bind(user_id.as_str())
        .bind(pq_dev_id.as_str())
        .bind(pk.as_slice())
        .bind(vec![0xBBu8; ML_KEM_768_CIPHERTEXT_LEN - 1])
        .bind([0x11u8; 12].as_slice())
        .bind(vec![0x22u8; 32])
        .bind([0x33u8; 16].as_slice())
        .bind(b"pg-bad-ct-len".as_slice())
        .bind(now)
        .execute(&pool)
        .await
        .unwrap_err();
        assert!(
            bad_kem_ct_len_err
                .to_string()
                .contains("chk_wrapped_key_envelopes_kem_ciphertext_len"),
            "expected chk_wrapped_key_envelopes_kem_ciphertext_len violation, got: {bad_kem_ct_len_err}"
        );

        let bad_env_consistency_err = sqlx::query(
            "INSERT INTO wrapped_key_envelopes \
             (envelope_id, workspace_id, resource_id, recipient_user_id, recipient_device_id, \
              key_version, wrap_algorithm, payload_cipher_suite, ephemeral_public_key, kem_ciphertext, \
              nonce, wrapped_key_ciphertext, integrity_tag, aad_context, status, created_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, 98, 'x25519-mlkem768-hkdf-sha256-aes-256-gcm', 'aes-256-gcm', \
                     $6, NULL, $7, $8, $9, $10, 'active', $11, NULL)",
        )
        .bind(Uuid::new_v4())
        .bind(ws_id.as_str())
        .bind(pq_res_id.as_str())
        .bind(user_id.as_str())
        .bind(pq_dev_id.as_str())
        .bind(pk.as_slice())
        .bind([0x11u8; 12].as_slice())
        .bind(vec![0x22u8; 32])
        .bind([0x33u8; 16].as_slice())
        .bind(b"pg-bad-env-cons".as_slice())
        .bind(now)
        .execute(&pool)
        .await
        .unwrap_err();
        assert!(
            bad_env_consistency_err
                .to_string()
                .contains("chk_wrapped_key_envelopes_kem_ciphertext_consistency"),
            "expected chk_wrapped_key_envelopes_kem_ciphertext_consistency violation, got: {bad_env_consistency_err}"
        );

        // --- Story #159 Migration 0008 + Postgres Store Parity ---
        {
            use sha2::{Digest as _, Sha256};
            use veil_server::{
                ExchangeSessionBinding, ExchangeSessionStore as _, IdentityStore as _,
                PasswordRotation, PostgresExchangeSessionStore, PostgresIdentityStore,
                SessionCreationLimits, TotpCommitOutcome,
                store::{SessionRecord, StepUpRecord, TotpEnrollmentRecord, TotpRateLimitState},
            };

            let identity_store = PostgresIdentityStore::new(pool.clone());
            let pg_user_id = UserId::new(format!("usr_pg159_{suffix}")).unwrap();
            let pg_user_name = format!("pg159_{suffix}@veil.test");
            identity_store
                .create_account(veil_server::store::AccountRecord {
                    user_id: pg_user_id.clone(),
                    username: pg_user_name,
                    password_hash: "$argon2id$v1".to_owned(),
                    role: AccountRole::User,
                    status: AccountStatus::Active,
                    credentials_version: 1,
                    created_at: now,
                    updated_at: now,
                    status_changed_at: None,
                })
                .await
                .unwrap();

            let derive_token_hash = |label: &str, idx: u8| -> [u8; 32] {
                let mut hasher = Sha256::new();
                hasher.update(suffix.as_bytes());
                hasher.update(b":");
                hasher.update(label.as_bytes());
                hasher.update([idx]);
                hasher.finalize().into()
            };

            let limits = SessionCreationLimits {
                max_active_per_user: 2,
                max_retained_per_user: 3,
            };
            let mk_sess = |sid: Uuid, idx: u8, ts: chrono::DateTime<Utc>| SessionRecord {
                session_id: sid,
                user_id: pg_user_id.clone(),
                device_id: None,
                access_token_hash: derive_token_hash("access", idx),
                refresh_token_hash: derive_token_hash("refresh", idx),
                access_expires_at: ts + chrono::TimeDelta::seconds(900),
                refresh_expires_at: ts + chrono::TimeDelta::seconds(3600),
                revoked_at: None,
                created_at: ts,
                last_refreshed_at: None,
            };

            // 159.4: Stale credentials_version rejected atomically in create_session.
            assert!(matches!(
                identity_store
                    .create_session(mk_sess(Uuid::new_v4(), 99, now), 99, limits)
                    .await,
                Err(ServerError::InvalidCredentials)
            ));

            // 159.7b: Create 4 sessions -> oldest deleted, 2nd revoked, newest 2 active.
            let mut pg_sids = Vec::new();
            for idx in 0..4u8 {
                let sid = Uuid::new_v4();
                let ts = now + chrono::TimeDelta::seconds(i64::from(idx) * 10);
                identity_store
                    .create_session(mk_sess(sid, idx, ts), 1, limits)
                    .await
                    .unwrap();
                identity_store
                    .create_step_up_assertion(StepUpRecord {
                        assertion_id: Uuid::new_v4(),
                        session_id: sid,
                        user_id: pg_user_id.clone(),
                        token_hash: derive_token_hash("step_up", idx),
                        verified_time_step: i64::from(idx) + 1,
                        issued_at: ts,
                        expires_at: ts + chrono::TimeDelta::seconds(300),
                        revoked_at: None,
                    })
                    .await
                    .unwrap();
                pg_sids.push(sid);
            }
            assert!(
                identity_store
                    .find_session_by_access_hash(&derive_token_hash("access", 0))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                identity_store
                    .find_step_up_by_token_hash(&derive_token_hash("step_up", 0))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                identity_store
                    .find_session_by_access_hash(&derive_token_hash("access", 1))
                    .await
                    .unwrap()
                    .unwrap()
                    .revoked_at
                    .is_some()
            );
            let active_sid = pg_sids[3];

            // 159.5 + 159.2: Conditional upsert_totp_enrollment + generation-guarded success/failure.
            let mk_pg_totp = |sid: Uuid| TotpEnrollmentRecord {
                user_id: pg_user_id.clone(),
                encrypted_seed: vec![0xAAu8; 36],
                seed_nonce: [0xBBu8; 12],
                key_version: 1,
                enrollment_generation: 1,
                confirmed: false,
                last_used_time_step: None,
                failed_attempts: 0,
                window_started_at: None,
                locked_until: None,
                created_at: now,
                updated_at: now,
                confirmed_at: None,
                enrolled_by_session_id: Some(sid),
                pending_expires_at: Some(now + chrono::TimeDelta::seconds(300)),
            };
            let g1 = identity_store
                .upsert_totp_enrollment(mk_pg_totp(pg_sids[2]), 1, now)
                .await
                .unwrap();
            assert_eq!(g1, 1);
            // Stale credentials_version and nonexistent session fail closed atomically.
            assert!(matches!(
                identity_store
                    .upsert_totp_enrollment(mk_pg_totp(active_sid), 99, now)
                    .await,
                Err(ServerError::Conflict {
                    code: "CREDENTIALS_CONFLICT",
                    ..
                })
            ));
            assert!(matches!(
                identity_store
                    .upsert_totp_enrollment(mk_pg_totp(Uuid::new_v4()), 1, now)
                    .await,
                Err(ServerError::SessionInvalid)
            ));
            let g2 = identity_store
                .upsert_totp_enrollment(mk_pg_totp(active_sid), 1, now)
                .await
                .unwrap();
            assert_eq!(g2, 2);
            assert_eq!(
                identity_store
                    .record_totp_failure(&pg_user_id, g1, now, 3, 300)
                    .await
                    .unwrap(),
                TotpRateLimitState::EnrollmentChanged
            );
            assert_eq!(
                identity_store
                    .record_totp_success(&pg_user_id, g1, Some(pg_sids[2]), 500, true, now)
                    .await
                    .unwrap(),
                TotpCommitOutcome::EnrollmentChanged
            );
            assert_eq!(
                identity_store
                    .record_totp_success(&pg_user_id, g2, Some(pg_sids[2]), 500, true, now)
                    .await
                    .unwrap(),
                TotpCommitOutcome::PendingSessionMismatch
            );
            assert_eq!(
                identity_store
                    .record_totp_success(&pg_user_id, g2, Some(active_sid), 500, true, now)
                    .await
                    .unwrap(),
                TotpCommitOutcome::Accepted
            );
            assert!(matches!(
                identity_store
                    .upsert_totp_enrollment(mk_pg_totp(active_sid), 1, now)
                    .await,
                Err(ServerError::Conflict {
                    code: "TOTP_ALREADY_ENROLLED",
                    ..
                })
            ));

            // 159.4 + 159.3: rotate_password_hash guards credentials_version & live confirmed-TOTP step-up.
            let pg_step_up_id = Uuid::new_v4();
            identity_store
                .create_step_up_assertion(veil_server::store::StepUpRecord {
                    assertion_id: pg_step_up_id,
                    session_id: active_sid,
                    user_id: pg_user_id.clone(),
                    token_hash: [0x99u8; 32],
                    verified_time_step: 500,
                    issued_at: now,
                    expires_at: now + chrono::TimeDelta::seconds(300),
                    revoked_at: None,
                })
                .await
                .unwrap();
            assert!(matches!(
                identity_store
                    .rotate_password_hash(PasswordRotation {
                        user_id: pg_user_id.clone(),
                        expected_credentials_version: 99,
                        new_password_hash: "$argon2id$v2".to_owned(),
                        keep_session_id: active_sid,
                        step_up_assertion_id: Some(pg_step_up_id),
                        now,
                    })
                    .await,
                Err(ServerError::Conflict {
                    code: "CREDENTIALS_CONFLICT",
                    ..
                })
            ));
            assert!(matches!(
                identity_store
                    .rotate_password_hash(PasswordRotation {
                        user_id: pg_user_id.clone(),
                        expected_credentials_version: 1,
                        new_password_hash: "$argon2id$v2".to_owned(),
                        keep_session_id: active_sid,
                        step_up_assertion_id: None,
                        now,
                    })
                    .await,
                Err(ServerError::TotpStepUpRequired)
            ));
            assert!(matches!(
                identity_store
                    .rotate_password_hash(PasswordRotation {
                        user_id: pg_user_id.clone(),
                        expected_credentials_version: 1,
                        new_password_hash: "$argon2id$v2".to_owned(),
                        keep_session_id: active_sid,
                        step_up_assertion_id: Some(pg_step_up_id),
                        now: now + chrono::TimeDelta::seconds(301),
                    })
                    .await,
                Err(ServerError::TotpStepUpExpired)
            ));
            let (rotated_ver, _) = identity_store
                .rotate_password_hash(PasswordRotation {
                    user_id: pg_user_id.clone(),
                    expected_credentials_version: 1,
                    new_password_hash: "$argon2id$v2".to_owned(),
                    keep_session_id: active_sid,
                    step_up_assertion_id: Some(pg_step_up_id),
                    now,
                })
                .await
                .unwrap();
            assert_eq!(rotated_ver, 2);

            // 159.7c: PostgresKeyVaultStore pagination + per-user device quota.
            let pg_kv_capped = PostgresKeyVaultStore::with_max_devices_per_user(pool.clone(), 2);
            let d1 = DeviceId::new(format!("dev_pg159_1_{suffix}")).unwrap();
            let d2 = DeviceId::new(format!("dev_pg159_2_{suffix}")).unwrap();
            let d3 = DeviceId::new(format!("dev_pg159_3_{suffix}")).unwrap();
            for (idx, did) in [&d1, &d2].iter().enumerate() {
                pg_kv_capped
                    .register_device_key(veil_server::DevicePublicKeyRecord {
                        device_id: (*did).clone(),
                        user_id: pg_user_id.clone(),
                        public_key_x25519: [0x41 + u8::try_from(idx).unwrap(); 32],
                        public_key_mlkem768: None,
                        public_key_ed25519: None,
                        algorithm: veil_server::DevicePublicKeyAlgorithm::X25519,
                        trust_posture: DeviceTrustPosture::Trusted,
                        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                        label: None,
                        status: DeviceKeyStatus::Active,
                        enrolled_at: now + chrono::TimeDelta::seconds(i64::try_from(idx).unwrap()),
                        revoked_at: None,
                    })
                    .await
                    .unwrap();
            }
            assert!(matches!(
                pg_kv_capped
                    .register_device_key(veil_server::DevicePublicKeyRecord {
                        device_id: d1.clone(),
                        user_id: pg_user_id.clone(),
                        public_key_x25519: [0x44; 32],
                        public_key_mlkem768: None,
                        public_key_ed25519: None,
                        algorithm: veil_server::DevicePublicKeyAlgorithm::X25519,
                        trust_posture: DeviceTrustPosture::Trusted,
                        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                        label: None,
                        status: DeviceKeyStatus::Active,
                        enrolled_at: now + chrono::TimeDelta::seconds(4),
                        revoked_at: None,
                    })
                    .await,
                Err(ServerError::Conflict {
                    code: "DEVICE_QUOTA_EXCEEDED",
                    ..
                })
            ));
            assert!(matches!(
                pg_kv_capped
                    .register_device_key(veil_server::DevicePublicKeyRecord {
                        device_id: d3,
                        user_id: pg_user_id.clone(),
                        public_key_x25519: [0x45; 32],
                        public_key_mlkem768: None,
                        public_key_ed25519: None,
                        algorithm: veil_server::DevicePublicKeyAlgorithm::X25519,
                        trust_posture: DeviceTrustPosture::Trusted,
                        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                        label: None,
                        status: DeviceKeyStatus::Active,
                        enrolled_at: now + chrono::TimeDelta::seconds(5),
                        revoked_at: None,
                    })
                    .await,
                Err(ServerError::Conflict {
                    code: "DEVICE_QUOTA_EXCEEDED",
                    ..
                })
            ));
            let pg_active_res = pg_kv_capped
                .list_active_envelope_resources_for_user(&ws_id, &pg_user_id)
                .await
                .unwrap();
            assert_eq!(pg_active_res, Vec::<ResourceId>::new());
            let pg_page = pg_kv_capped
                .list_user_devices_paginated(&pg_user_id, true, 1, 0)
                .await
                .unwrap();
            assert_eq!(pg_page.devices.len(), 1);
            assert!(pg_page.has_more);
            assert_eq!(pg_page.next_offset, Some(1));

            // 159.7a: PostgresExchangeSessionStore capacity cap + consumed/expired reclamation.
            sqlx::query("DELETE FROM ephemeral_exchange_sessions")
                .execute(&pool)
                .await
                .unwrap();
            let pg_ex = PostgresExchangeSessionStore::with_max_sessions(pool.clone(), 2);
            let ex1 = pg_ex
                .create_session(
                    pg_user_id.clone(),
                    active_sid,
                    d1.clone(),
                    ws_id.clone(),
                    pq_res_id.clone(),
                    now,
                    60,
                )
                .await
                .unwrap();
            let _ex2 = pg_ex
                .create_session(
                    pg_user_id.clone(),
                    active_sid,
                    d1.clone(),
                    ws_id.clone(),
                    pq_res_id.clone(),
                    now,
                    60,
                )
                .await
                .unwrap();
            let ex3_err = pg_ex
                .create_session(
                    pg_user_id.clone(),
                    active_sid,
                    d1.clone(),
                    ws_id.clone(),
                    pq_res_id.clone(),
                    now,
                    60,
                )
                .await
                .unwrap_err();
            assert!(matches!(
                ex3_err,
                ServerError::TooManyRequests {
                    code: "EXCHANGE_SESSION_CAPACITY_EXCEEDED",
                    ..
                }
            ));
            // Consuming ex1 frees capacity via consumed-row reclamation when at cap.
            let consumed = pg_ex
                .consume_session(&ExchangeSessionBinding {
                    exchange_session_id: ex1.exchange_session_id,
                    expected_nonce: &ex1.retrieval_nonce,
                    user_id: &pg_user_id,
                    session_id: active_sid,
                    device_id: &d1,
                    workspace_id: &ws_id,
                    resource_id: &pq_res_id,
                    now,
                })
                .await
                .unwrap();
            assert!(consumed.is_ok());
            let _ex3_ok = pg_ex
                .create_session(
                    pg_user_id.clone(),
                    active_sid,
                    d1.clone(),
                    ws_id.clone(),
                    pq_res_id.clone(),
                    now,
                    60,
                )
                .await
                .unwrap();
        }

        // --- Story #160 Postgres Store Parity (Items 160.5 & 160.6) ---
        {
            use veil_server::{
                AtomicRoleAssignmentRequest, AtomicRoleRevocationRequest, IdentityStore as _,
                PostgresIdentityStore, WorkspaceRoleAssignment,
            };

            let pg_identity = PostgresIdentityStore::new(pool.clone());
            let pg_policy = Arc::new(veil_server::PostgresPolicyStore::new(pool.clone()));
            let pg_owner1 = UserId::new(format!("usr_pg160_o1_{suffix}")).unwrap();
            let pg_owner2 = UserId::new(format!("usr_pg160_o2_{suffix}")).unwrap();
            let pg_ws_admin = UserId::new(format!("usr_pg160_adm_{suffix}")).unwrap();
            let pg_ws160 = WorkspaceId::new(format!("ws_pg160_atomic_{suffix}")).unwrap();
            let pg_doc160 = ResourceId::new(format!("res_pg160_doc_{suffix}")).unwrap();

            for (uid, uname) in [
                (&pg_owner1, format!("pg160_o1_{suffix}@veil.test")),
                (&pg_owner2, format!("pg160_o2_{suffix}@veil.test")),
                (&pg_ws_admin, format!("pg160_adm_{suffix}@veil.test")),
            ] {
                pg_identity
                    .create_account(veil_server::store::AccountRecord {
                        user_id: uid.clone(),
                        username: uname,
                        password_hash: "$argon2id$v1".to_owned(),
                        role: AccountRole::User,
                        status: AccountStatus::Active,
                        credentials_version: 1,
                        created_at: now,
                        updated_at: now,
                        status_changed_at: None,
                    })
                    .await
                    .unwrap();
            }

            for uid in [&pg_owner1, &pg_owner2] {
                pg_policy
                    .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                        actor_is_global_admin: true,
                        assignment: WorkspaceRoleAssignment {
                            workspace_id: pg_ws160.clone(),
                            resource_id: None,
                            user_id: uid.clone(),
                            role: WorkspaceRole::Owner,
                            granted_by: uid.clone(),
                            granted_at: now,
                            revoked_at: None,
                        },
                    })
                    .await
                    .unwrap();
            }
            pg_policy
                .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                    actor_is_global_admin: true,
                    assignment: WorkspaceRoleAssignment {
                        workspace_id: pg_ws160.clone(),
                        resource_id: None,
                        user_id: pg_ws_admin.clone(),
                        role: WorkspaceRole::Admin,
                        granted_by: pg_owner1.clone(),
                        granted_at: now,
                        revoked_at: None,
                    },
                })
                .await
                .unwrap();

            // 160.5 parity: WorkspaceAdmin cannot assign or revoke resource-scoped roles on a workspace Owner.
            assert!(matches!(
                pg_policy
                    .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                        actor_is_global_admin: false,
                        assignment: WorkspaceRoleAssignment {
                            workspace_id: pg_ws160.clone(),
                            resource_id: Some(pg_doc160.clone()),
                            user_id: pg_owner1.clone(),
                            role: WorkspaceRole::Viewer,
                            granted_by: pg_ws_admin.clone(),
                            granted_at: now,
                            revoked_at: None,
                        },
                    })
                    .await,
                Err(ServerError::PolicyDenied {
                    code: "INSUFFICIENT_ROLE_PRIVILEGE",
                    ..
                })
            ));
            // Owner CAN assign a resource-scoped role on self; WorkspaceAdmin still cannot revoke it.
            pg_policy
                .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                    actor_is_global_admin: false,
                    assignment: WorkspaceRoleAssignment {
                        workspace_id: pg_ws160.clone(),
                        resource_id: Some(pg_doc160.clone()),
                        user_id: pg_owner1.clone(),
                        role: WorkspaceRole::Editor,
                        granted_by: pg_owner1.clone(),
                        granted_at: now,
                        revoked_at: None,
                    },
                })
                .await
                .unwrap();
            assert!(matches!(
                pg_policy
                    .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                        actor_user_id: pg_ws_admin.clone(),
                        actor_is_global_admin: false,
                        workspace_id: pg_ws160.clone(),
                        resource_id: Some(pg_doc160.clone()),
                        target_user_id: pg_owner1.clone(),
                        workspace_only: false,
                        now,
                    })
                    .await,
                Err(ServerError::PolicyDenied {
                    code: "INSUFFICIENT_ROLE_PRIVILEGE",
                    ..
                })
            ));
            assert!(
                pg_policy
                    .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                        actor_user_id: pg_owner1.clone(),
                        actor_is_global_admin: false,
                        workspace_id: pg_ws160.clone(),
                        resource_id: Some(pg_doc160),
                        target_user_id: pg_owner1.clone(),
                        workspace_only: false,
                        now,
                    })
                    .await
                    .unwrap()
            );

            // Concurrent last-owner demotion barrier race on live Postgres advisory lock.
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let t1 = {
                let p = Arc::clone(&pg_policy);
                let b = Arc::clone(&barrier);
                let ws = pg_ws160.clone();
                let u = pg_owner1.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    p.assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                        actor_is_global_admin: false,
                        assignment: WorkspaceRoleAssignment {
                            workspace_id: ws,
                            resource_id: None,
                            user_id: u.clone(),
                            role: WorkspaceRole::Admin,
                            granted_by: u,
                            granted_at: now,
                            revoked_at: None,
                        },
                    })
                    .await
                })
            };
            let t2 = {
                let p = Arc::clone(&pg_policy);
                let b = Arc::clone(&barrier);
                let ws = pg_ws160.clone();
                let u = pg_owner2.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    p.assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                        actor_is_global_admin: false,
                        assignment: WorkspaceRoleAssignment {
                            workspace_id: ws,
                            resource_id: None,
                            user_id: u.clone(),
                            role: WorkspaceRole::Admin,
                            granted_by: u,
                            granted_at: now,
                            revoked_at: None,
                        },
                    })
                    .await
                })
            };
            let (r1, r2) = tokio::join!(t1, t2);
            let (r1, r2) = (r1.unwrap(), r2.unwrap());
            assert_eq!(usize::from(r1.is_ok()) + usize::from(r2.is_ok()), 1);
            let loser_err = if r1.is_err() {
                r1.unwrap_err()
            } else {
                r2.unwrap_err()
            };
            assert!(matches!(
                loser_err,
                ServerError::Conflict {
                    code: "LAST_WORKSPACE_OWNER",
                    ..
                }
            ));

            // Reserved manifest rejection in PostgresPolicyStore atomic revoke.
            assert!(matches!(
                pg_policy
                    .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                        actor_user_id: pg_owner1.clone(),
                        actor_is_global_admin: true,
                        workspace_id: pg_ws160.clone(),
                        resource_id: Some(ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap()),
                        target_user_id: pg_owner2.clone(),
                        workspace_only: false,
                        now,
                    })
                    .await,
                Err(ServerError::BadRequest {
                    code: "RESERVED_MANIFEST_RESOURCE_ID",
                    ..
                })
            ));

            // 160.6a: Postgres exact successor + exhaustion parity.
            let pg_step_res = ResourceId::new(format!("res_pg160_step_{suffix}")).unwrap();
            let pg_step_record = OpaqueResourceRecord {
                workspace_id: ws_id.clone(),
                resource_id: pg_step_res.clone(),
                current_blob_id: BlobId::new(format!("blob_pg160_step_v1_{suffix}")).unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: user_id.clone(),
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
            let pg_step_env_v1 =
                make_envelope(&ws_id, &pg_step_res, &user_id, &device_id, 1, 0x21, now);
            vault
                .create_resource_with_envelopes(pg_step_record, vec![pg_step_env_v1])
                .await
                .unwrap();
            let pg_jump_env =
                make_envelope(&ws_id, &pg_step_res, &user_id, &device_id, 3, 0x22, now);
            assert!(matches!(
                vault
                    .rotate_resource_keys(
                        &ws_id,
                        &pg_step_res,
                        BlobId::new(format!("blob_pg160_step_v3_{suffix}")).unwrap(),
                        3,
                        Some(1),
                        vec![pg_jump_env],
                        false,
                        now,
                    )
                    .await,
                Err(ServerError::Conflict {
                    code: "INVALID_KEY_VERSION_STEP",
                    ..
                })
            ));

            let pg_max_res = ResourceId::new(format!("res_pg160_max_{suffix}")).unwrap();
            let pg_max_record = OpaqueResourceRecord {
                workspace_id: ws_id.clone(),
                resource_id: pg_max_res.clone(),
                current_blob_id: BlobId::new(format!("blob_pg160_max_{suffix}")).unwrap(),
                current_key_version: i32::MAX as u32,
                classification_tags: vec![],
                created_by: user_id.clone(),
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
            vault.create_opaque_resource(pg_max_record).await.unwrap();
            let pg_overflow_ver = (i32::MAX as u32) + 1;
            let pg_overflow_env = make_envelope(
                &ws_id,
                &pg_max_res,
                &user_id,
                &device_id,
                pg_overflow_ver,
                0x23,
                now,
            );
            assert!(matches!(
                vault
                    .rotate_resource_keys(
                        &ws_id,
                        &pg_max_res,
                        BlobId::new(format!("blob_pg160_ovf_{suffix}")).unwrap(),
                        pg_overflow_ver,
                        None,
                        vec![pg_overflow_env],
                        false,
                        now,
                    )
                    .await,
                Err(ServerError::Conflict {
                    code: "KEY_VERSION_EXHAUSTED",
                    ..
                })
            ));

            // 160.6b: Postgres active-epoch projection methods parity.
            let pg_posture = vault
                .summarize_envelope_epoch_posture(&ws_id, &pq_res_id, 1)
                .await
                .unwrap();
            assert!(pg_posture.all_active_envelopes_pq_hybrid());
            let pg_recips = vault
                .list_active_epoch_recipient_user_ids(&ws_id, &pq_res_id, 1)
                .await
                .unwrap();
            assert_eq!(pg_recips, vec![user_id.clone()]);
            let pg_dev_envs = vault
                .list_active_envelopes_for_device_version(
                    &ws_id, &pq_res_id, &user_id, &pq_dev_id, 1,
                )
                .await
                .unwrap();
            assert_eq!(pg_dev_envs.len(), 1);
        }
    }
}

#[tokio::test]
async fn in_memory_key_vault_envelope_id_uniqueness_revoked_slot_and_role_cascade() {
    let srv = PolicyVaultTestServer::spawn().await;
    let now = Utc::now();
    let ws = WorkspaceId::new("ws_mem_parity_fix").unwrap();
    let res = ResourceId::new("res_mem_parity_fix").unwrap();
    let uid = UserId::new("usr_mem_parity_fix").unwrap();
    let dev1 = DeviceId::new("dev_mem_parity_1").unwrap();
    let dev2 = DeviceId::new("dev_mem_parity_2").unwrap();

    for dev in [&dev1, &dev2] {
        srv.key_vault
            .register_device_key(veil_server::DevicePublicKeyRecord {
                device_id: dev.clone(),
                user_id: uid.clone(),
                public_key_x25519: [0x21; 32],
                public_key_mlkem768: None,
                public_key_ed25519: None,
                algorithm: veil_server::DevicePublicKeyAlgorithm::X25519,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    let env1 = make_envelope(&ws, &res, &uid, &dev1, 1, 0x41, now);
    let env1_id = env1.envelope_id;
    srv.key_vault
        .create_resource_with_envelopes(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: res.clone(),
                current_blob_id: BlobId::new("blob_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: uid.clone(),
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
            vec![env1.clone()],
        )
        .await
        .unwrap();

    // 1. rotate_resource_keys with duplicate envelope_id INSIDE batch -> ENVELOPE_ALREADY_EXISTS.
    let shared_id = Uuid::new_v4();
    let mut r1 = make_envelope(&ws, &res, &uid, &dev1, 2, 0x42, now);
    let mut r2 = make_envelope(&ws, &res, &uid, &dev2, 2, 0x43, now);
    r1.envelope_id = shared_id;
    r2.envelope_id = shared_id;
    assert!(matches!(
        srv.key_vault
            .rotate_resource_keys(
                &ws,
                &res,
                BlobId::new("blob_v2_bad").unwrap(),
                2,
                Some(1),
                vec![r1, r2],
                false,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "ENVELOPE_ALREADY_EXISTS",
            ..
        })
    ));

    // 2. rotate_resource_keys colliding with EXISTING env1_id -> ENVELOPE_ALREADY_EXISTS and env1 untouched.
    let mut colliding = make_envelope(&ws, &res, &uid, &dev1, 2, 0x44, now);
    colliding.envelope_id = env1_id;
    assert!(matches!(
        srv.key_vault
            .rotate_resource_keys(
                &ws,
                &res,
                BlobId::new("blob_v2_collide").unwrap(),
                2,
                Some(1),
                vec![colliding],
                false,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "ENVELOPE_ALREADY_EXISTS",
            ..
        })
    ));
    let still_v1 = srv
        .key_vault
        .find_opaque_resource(&ws, &res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_v1.current_key_version, 1);

    // 3. Revoking env1 and re-inserting at v1 returns ENVELOPE_REVOKED_AT_VERSION (not ENVELOPE_VERSION_CONFLICT).
    srv.key_vault
        .revoke_resource_envelopes(&ws, &res, None, Some(&dev1), Some(1), now)
        .await
        .unwrap();
    assert!(matches!(
        srv.key_vault
            .store_wrapped_envelope(make_envelope(&ws, &res, &uid, &dev1, 1, 0x45, now))
            .await,
        Err(ServerError::Conflict {
            code: "ENVELOPE_REVOKED_AT_VERSION",
            ..
        })
    ));

    // 4. InMemoryPolicyStore workspace-level role revocation cascade-revokes resource-scoped roles.
    srv.policy_store
        .upsert_role_assignment(veil_server::WorkspaceRoleAssignment {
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
    srv.policy_store
        .upsert_role_assignment(veil_server::WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: Some(res.clone()),
            user_id: uid.clone(),
            role: WorkspaceRole::Owner,
            granted_by: uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    assert!(
        srv.policy_store
            .revoke_workspace_level_role_only(&ws, &uid, now)
            .await
            .unwrap()
    );
    let remaining_inmem = srv
        .policy_store
        .list_user_role_assignments(&ws, &uid)
        .await
        .unwrap();
    assert_eq!(remaining_inmem.len(), 1);
    assert_eq!(remaining_inmem[0].resource_id.as_ref(), Some(&res));

    srv.policy_store
        .upsert_role_assignment(veil_server::WorkspaceRoleAssignment {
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
    assert!(
        srv.policy_store
            .revoke_role_assignment(&ws, None, &uid, now)
            .await
            .unwrap()
    );
    assert_eq!(
        srv.policy_store
            .list_user_role_assignments(&ws, &uid)
            .await
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test]
async fn device_inventory_listing_is_bounded_paginated_and_enforces_per_user_quota() {
    let srv = PolicyVaultTestServer::spawn_with_config(|cfg| {
        cfg.max_devices_per_user = 5;
    })
    .await;

    let (alice_id, alice_access, alice_step_up) = srv
        .provision_actor_with_step_up("dev_page_alice@veil.test", "DevPageStrongPass!1", false)
        .await;

    // Enroll 5 devices (hits configured quota of 5).
    for idx in 0..5u8 {
        let secret = StaticSecret::from([0x20 + idx; 32]);
        let public_b64 = BASE64_STANDARD.encode(DalekPublicKey::from(&secret).as_bytes());
        let resp = srv
            .client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(&alice_access)
            .header(STEP_UP_HEADER, &alice_step_up)
            .json(&json!({
                "device_id": format!("dev_pg_{idx:02}"),
                "public_key_b64": public_b64,
                "label": format!("Device {idx}")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        srv.clock.advance_secs(1);
    }

    // 6th distinct device is rejected with 409 DEVICE_QUOTA_EXCEEDED.
    let extra_secret = StaticSecret::from([0x77; 32]);
    let extra_b64 = BASE64_STANDARD.encode(DalekPublicKey::from(&extra_secret).as_bytes());
    let quota_resp = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "device_id": "dev_pg_05",
            "public_key_b64": extra_b64
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(quota_resp.status(), StatusCode::CONFLICT);
    let quota_err: Value = quota_resp.json().await.unwrap();
    assert_eq!(quota_err["error"]["code"], "DEVICE_QUOTA_EXCEEDED");

    // limit=0 fails closed with 400 INVALID_PAGINATION.
    let bad_limit = srv
        .client
        .get(srv.url("/v1/devices?limit=0"))
        .bearer_auth(&alice_access)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_limit.status(), StatusCode::BAD_REQUEST);
    let bad_err: Value = bad_limit.json().await.unwrap();
    assert_eq!(bad_err["error"]["code"], "INVALID_PAGINATION");

    // Paginate through all 5 devices in pages of 2.
    let p1: Value = srv
        .client
        .get(srv.url("/v1/devices?limit=2&offset=0"))
        .bearer_auth(&alice_access)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p1["devices"].as_array().unwrap().len(), 2);
    assert_eq!(p1["next_offset"], 2);
    assert_eq!(p1["truncated"], true);

    let p2: Value = srv
        .client
        .get(srv.url("/v1/devices?limit=2&offset=2"))
        .bearer_auth(&alice_access)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p2["devices"].as_array().unwrap().len(), 2);
    assert_eq!(p2["next_offset"], 4);
    assert_eq!(p2["truncated"], true);

    let p3: Value = srv
        .client
        .get(srv.url("/v1/devices?limit=2&offset=4"))
        .bearer_auth(&alice_access)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p3["devices"].as_array().unwrap().len(), 1);
    assert!(p3.get("next_offset").is_none());
    assert!(p3.get("truncated").is_none());

    // Over-ceiling limit=9999 is clamped cleanly by the server without error.
    let clamped: Value = srv
        .client
        .get(srv.url("/v1/devices?limit=9999"))
        .bearer_auth(&alice_access)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clamped["devices"].as_array().unwrap().len(), 5);

    // Revoke dev_pg_01 and verify /v1/users/{id}/devices/public-keys paginates active devices only.
    let rev = srv
        .client
        .post(srv.url("/v1/devices/dev_pg_01/revoke"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::OK);

    let pub_p1: Value = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{alice_id}/devices/public-keys?device_id=dev_pg_00&limit=2&offset=0"
        )))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pub_p1["devices"].as_array().unwrap().len(), 2);
    assert_eq!(pub_p1["next_offset"], 2);
    assert_eq!(pub_p1["truncated"], true);
    assert!(
        pub_p1["devices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["device_id"] != "dev_pg_01")
    );
}

#[tokio::test]
async fn denied_request_audit_throttle_caps_repeated_denials_per_principal_and_resets_after_window()
{
    let srv = PolicyVaultTestServer::spawn_with_config(|cfg| {
        cfg.audit_denial_burst = 3;
        cfg.audit_denial_window_secs = 60;
    })
    .await;

    let (alice_id, alice_access, alice_step_up) = srv
        .provision_actor_with_step_up("audit_spam_a@veil.test", "AuditSpamStrongPass!1", false)
        .await;
    let (bob_id, bob_access, bob_step_up) = srv
        .provision_actor_with_step_up("audit_spam_b@veil.test", "AuditSpamStrongPass!2", false)
        .await;

    // Enroll one active device each so requests reach policy denial (NO_ROLE_ASSIGNMENT).
    for (access, step_up, dev_id, seed) in [
        (&alice_access, &alice_step_up, "dev_spam_a", 0x51u8),
        (&bob_access, &bob_step_up, "dev_spam_b", 0x52u8),
    ] {
        let pk = BASE64_STANDARD
            .encode(DalekPublicKey::from(&StaticSecret::from([seed; 32])).as_bytes());
        let resp = srv
            .client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(access)
            .header(STEP_UP_HEADER, step_up)
            .json(&json!({ "device_id": dev_id, "public_key_b64": pk }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Alice triggers 10 NO_ROLE_ASSIGNMENT denials across 10 DIFFERENT attacker-chosen workspace_ids
    // (proving workspace_id rotation cannot bypass per-principal throttling!).
    for idx in 0..10usize {
        let resp = srv
            .client
            .get(srv.url(&format!(
                "/v1/keys/envelopes/res_spam_{idx}?workspace_id=ws_random_{idx}&device_id=dev_spam_a"
            )))
            .bearer_auth(&alice_access)
            .header(STEP_UP_HEADER, &alice_step_up)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "NO_ROLE_ASSIGNMENT");
    }

    // Bob's denial MUST still be audited (throttling is strictly per-principal!).
    let bob_resp = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_spam_bob?workspace_id=ws_bob&device_id=dev_spam_b"))
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_resp.status(), StatusCode::FORBIDDEN);

    // Alice triggers a DIFFERENT reason_code (DEVICE_NOT_REGISTERED) -> still audited immediately.
    let diff_reason = srv
        .client
        .get(srv.url(
            "/v1/keys/envelopes/res_spam_0?workspace_id=ws_random_0&device_id=dev_missing_999",
        ))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(diff_reason.status(), StatusCode::FORBIDDEN);

    let entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    let alice_no_role = entries
        .iter()
        .filter(|e| {
            e.actor_user_id.as_str() == alice_id
                && e.decision == "deny"
                && e.reason_code == "NO_ROLE_ASSIGNMENT"
        })
        .count();
    let alice_dev_missing = entries
        .iter()
        .filter(|e| {
            e.actor_user_id.as_str() == alice_id
                && e.decision == "deny"
                && e.reason_code == "DEVICE_NOT_REGISTERED"
        })
        .count();
    let bob_no_role = entries
        .iter()
        .filter(|e| {
            e.actor_user_id.as_str() == bob_id
                && e.decision == "deny"
                && e.reason_code == "NO_ROLE_ASSIGNMENT"
        })
        .count();
    assert_eq!(alice_no_role, 3, "Alice's burst must be capped at 3");
    assert_eq!(
        alice_dev_missing, 1,
        "distinct reason_code must still be audited"
    );
    assert_eq!(
        bob_no_role, 1,
        "other principal's denial must still be audited"
    );

    // Advance clock past window -> Alice's next NO_ROLE_ASSIGNMENT denial is audited again (4th row).
    srv.clock.advance_secs(61);
    let after_win = srv
        .client
        .get(
            srv.url("/v1/keys/envelopes/res_spam_after?workspace_id=ws_after&device_id=dev_spam_a"),
        )
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(after_win.status(), StatusCode::FORBIDDEN);

    let entries_after = srv.audit_store.list_audit_entries(None).await.unwrap();
    verify_audit_chain(&entries_after).unwrap();
    let alice_no_role_after = entries_after
        .iter()
        .filter(|e| {
            e.actor_user_id.as_str() == alice_id
                && e.decision == "deny"
                && e.reason_code == "NO_ROLE_ASSIGNMENT"
        })
        .count();
    assert_eq!(alice_no_role_after, 4);
}

#[tokio::test]
async fn policy_management_endpoints_reject_manifest_targeted_abac_rules_fail_closed() {
    let srv = PolicyVaultTestServer::spawn().await;
    let (_admin_id, admin_access, admin_step_up) = srv
        .provision_actor_with_step_up("admin_abac160@veil.test", "AdminAbac!2026", true)
        .await;
    let (owner_id, owner_access, owner_step_up) = srv
        .provision_actor_with_step_up("owner_abac160@veil.test", "OwnerAbac!2026", false)
        .await;
    let ws = "ws_manifest_abac_160_3";

    // Assign Owner role and seed a valid workspace-scoped rule first.
    let assign = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws}/roles")))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({ "user_id": owner_id, "role": "owner" }))
        .send()
        .await
        .unwrap();
    assert_eq!(assign.status(), StatusCode::CREATED);

    let create_valid = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws}/rules")))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "effect": "allow",
            "priority": 10,
            "condition": { "type": "always" },
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_valid.status(), StatusCode::CREATED);
    let valid_rule_body: Value = create_valid.json().await.unwrap();
    let valid_rule_id = valid_rule_body["rule_id"].as_str().unwrap().to_owned();

    // All three policy-management write endpoints MUST reject BOTH reserved manifest IDs fail-closed!
    for manifest_id in [
        veil_core::WORKSPACE_MANIFEST_RESOURCE_ID,
        veil_core::LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        // 1. POST /v1/policies/{ws}/rules
        let post_bad = srv
            .client
            .post(srv.url(&format!("/v1/policies/{ws}/rules")))
            .bearer_auth(&admin_access)
            .header(STEP_UP_HEADER, &admin_step_up)
            .json(&json!({
                "resource_id": manifest_id,
                "effect": "deny",
                "priority": 100,
                "condition": { "type": "always" },
                "enabled": true,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(post_bad.status(), StatusCode::BAD_REQUEST);
        let post_body: Value = post_bad.json().await.unwrap();
        assert_eq!(post_body["error"]["code"], "RESERVED_MANIFEST_RESOURCE_ID");
        let msg = post_body["error"]["message"].as_str().unwrap();
        assert!(msg.contains("omit resource_id") && msg.contains("workspace-scoped"));

        // 2. PUT /v1/policies/{ws}/rules/{valid_rule_id}
        let put_bad = srv
            .client
            .put(srv.url(&format!("/v1/policies/{ws}/rules/{valid_rule_id}")))
            .bearer_auth(&admin_access)
            .header(STEP_UP_HEADER, &admin_step_up)
            .json(&json!({
                "resource_id": manifest_id,
                "effect": "allow",
                "priority": 10,
                "condition": { "type": "always" },
                "enabled": true,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(put_bad.status(), StatusCode::BAD_REQUEST);
        let put_body: Value = put_bad.json().await.unwrap();
        assert_eq!(put_body["error"]["code"], "RESERVED_MANIFEST_RESOURCE_ID");

        // 3. PUT /v1/policies/{ws} (batch with one valid + one manifest-targeted rule -> atomic reject)
        let replace_bad = srv
            .client
            .put(srv.url(&format!("/v1/policies/{ws}")))
            .bearer_auth(&admin_access)
            .header(STEP_UP_HEADER, &admin_step_up)
            .json(&json!({
                "rules": [
                    {
                        "effect": "allow",
                        "priority": 5,
                        "condition": { "type": "always" },
                        "enabled": true,
                    },
                    {
                        "resource_id": manifest_id,
                        "effect": "deny",
                        "priority": 50,
                        "condition": { "type": "always" },
                        "enabled": true,
                    }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(replace_bad.status(), StatusCode::BAD_REQUEST);
        let rep_body: Value = replace_bad.json().await.unwrap();
        assert_eq!(rep_body["error"]["code"], "RESERVED_MANIFEST_RESOURCE_ID");

        // Original valid workspace-scoped rule MUST remain intact!
        let list_rules: Value = srv
            .client
            .get(srv.url(&format!("/v1/policies/{ws}/rules")))
            .bearer_auth(&admin_access)
            .header(STEP_UP_HEADER, &admin_step_up)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let rules_arr = list_rules["rules"].as_array().unwrap();
        assert_eq!(rules_arr.len(), 1);
        assert_eq!(rules_arr[0]["rule_id"], valid_rule_id);
        assert!(rules_arr[0].get("resource_id").is_none() || rules_arr[0]["resource_id"].is_null());
    }

    // Verify a workspace-scoped Deny rule (resource_id omitted) IS enforced on manifest retrieval!
    let enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&owner_access)
        .header(STEP_UP_HEADER, &owner_step_up)
        .json(&json!({
            "device_id": "dev_owner_abac160",
            "public_key_b64": valid_x25519_b64(0x61),
            "label": "owner-dev",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll.status(), StatusCode::OK);

    let add_ws_deny = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws}/rules")))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "effect": "deny",
            "priority": 100,
            "condition": { "type": "action_in", "actions": ["key_unwrap_read"] },
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_ws_deny.status(), StatusCode::CREATED);

    let manifest_get = srv
        .client
        .get(srv.url(&format!(
            "/v1/keys/envelopes/res_workspace_manifest?workspace_id={ws}&device_id=dev_owner_abac160"
        )))
        .bearer_auth(&owner_access)
        .header(STEP_UP_HEADER, &owner_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(manifest_get.status(), StatusCode::FORBIDDEN);
    let mg_body: Value = manifest_get.json().await.unwrap();
    assert_eq!(mg_body["error"]["code"], "EXPLICIT_ABAC_DENY");
}

#[tokio::test]
async fn atomic_role_mutations_enforce_grantor_authority_last_owner_and_manifest_rejection() {
    use veil_server::{
        AtomicRoleAssignmentRequest, AtomicRoleRevocationRequest, WorkspaceRoleAssignment,
    };

    let store = Arc::new(InMemoryPolicyStore::new());
    let now = Utc::now();
    let ws = WorkspaceId::new("ws_atomic_store_160_5").unwrap();
    let owner1 = UserId::new("usr_owner1_160_5").unwrap();
    let owner2 = UserId::new("usr_owner2_160_5").unwrap();
    let ws_admin = UserId::new("usr_admin_160_5").unwrap();
    let member = UserId::new("usr_member_160_5").unwrap();
    let revoked_actor = UserId::new("usr_revoked_actor_160_5").unwrap();

    // GlobalAdmin seeds initial owner1 + ws_admin.
    store
        .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
            actor_is_global_admin: true,
            assignment: WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: None,
                user_id: owner1.clone(),
                role: WorkspaceRole::Owner,
                granted_by: owner1.clone(),
                granted_at: now,
                revoked_at: None,
            },
        })
        .await
        .unwrap();
    store
        .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
            actor_is_global_admin: true,
            assignment: WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: None,
                user_id: ws_admin.clone(),
                role: WorkspaceRole::Admin,
                granted_by: owner1.clone(),
                granted_at: now,
                revoked_at: None,
            },
        })
        .await
        .unwrap();

    // 1. Revoked / non-admin grantor fails closed with AdminRequired.
    assert!(matches!(
        store
            .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                actor_is_global_admin: false,
                assignment: WorkspaceRoleAssignment {
                    workspace_id: ws.clone(),
                    resource_id: None,
                    user_id: member.clone(),
                    role: WorkspaceRole::Editor,
                    granted_by: revoked_actor.clone(),
                    granted_at: now,
                    revoked_at: None,
                },
            })
            .await,
        Err(ServerError::AdminRequired)
    ));

    // 2. WorkspaceAdmin cannot grant Owner, demote Owner, or revoke Owner.
    assert!(matches!(
        store
            .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                actor_is_global_admin: false,
                assignment: WorkspaceRoleAssignment {
                    workspace_id: ws.clone(),
                    resource_id: None,
                    user_id: member.clone(),
                    role: WorkspaceRole::Owner,
                    granted_by: ws_admin.clone(),
                    granted_at: now,
                    revoked_at: None,
                },
            })
            .await,
        Err(ServerError::PolicyDenied {
            code: "INSUFFICIENT_ROLE_PRIVILEGE",
            ..
        })
    ));
    assert!(matches!(
        store
            .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                actor_is_global_admin: false,
                assignment: WorkspaceRoleAssignment {
                    workspace_id: ws.clone(),
                    resource_id: None,
                    user_id: owner1.clone(),
                    role: WorkspaceRole::Editor,
                    granted_by: ws_admin.clone(),
                    granted_at: now,
                    revoked_at: None,
                },
            })
            .await,
        Err(ServerError::PolicyDenied {
            code: "INSUFFICIENT_ROLE_PRIVILEGE",
            ..
        })
    ));
    assert!(matches!(
        store
            .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                actor_user_id: ws_admin.clone(),
                actor_is_global_admin: false,
                workspace_id: ws.clone(),
                resource_id: None,
                target_user_id: owner1.clone(),
                workspace_only: false,
                now,
            })
            .await,
        Err(ServerError::PolicyDenied {
            code: "INSUFFICIENT_ROLE_PRIVILEGE",
            ..
        })
    ));
    // WorkspaceAdmin also cannot assign or revoke a resource-scoped role on a workspace-level Owner.
    let admin_probe_doc = ResourceId::new("res_owner_protected_160_5").unwrap();
    assert!(matches!(
        store
            .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                actor_is_global_admin: false,
                assignment: WorkspaceRoleAssignment {
                    workspace_id: ws.clone(),
                    resource_id: Some(admin_probe_doc.clone()),
                    user_id: owner1.clone(),
                    role: WorkspaceRole::Viewer,
                    granted_by: ws_admin.clone(),
                    granted_at: now,
                    revoked_at: None,
                },
            })
            .await,
        Err(ServerError::PolicyDenied {
            code: "INSUFFICIENT_ROLE_PRIVILEGE",
            ..
        })
    ));
    assert!(matches!(
        store
            .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                actor_user_id: ws_admin.clone(),
                actor_is_global_admin: false,
                workspace_id: ws.clone(),
                resource_id: Some(admin_probe_doc.clone()),
                target_user_id: owner1.clone(),
                workspace_only: false,
                now,
            })
            .await,
        Err(ServerError::PolicyDenied {
            code: "INSUFFICIENT_ROLE_PRIVILEGE",
            ..
        })
    ));
    // Even if the Owner already holds a resource-scoped Editor role, WorkspaceAdmin cannot modify or revoke it.
    store
        .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
            actor_is_global_admin: false,
            assignment: WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: Some(admin_probe_doc.clone()),
                user_id: owner1.clone(),
                role: WorkspaceRole::Editor,
                granted_by: owner1.clone(),
                granted_at: now,
                revoked_at: None,
            },
        })
        .await
        .unwrap();
    assert!(matches!(
        store
            .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                actor_is_global_admin: false,
                assignment: WorkspaceRoleAssignment {
                    workspace_id: ws.clone(),
                    resource_id: Some(admin_probe_doc.clone()),
                    user_id: owner1.clone(),
                    role: WorkspaceRole::Viewer,
                    granted_by: ws_admin.clone(),
                    granted_at: now,
                    revoked_at: None,
                },
            })
            .await,
        Err(ServerError::PolicyDenied {
            code: "INSUFFICIENT_ROLE_PRIVILEGE",
            ..
        })
    ));
    assert!(matches!(
        store
            .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                actor_user_id: ws_admin.clone(),
                actor_is_global_admin: false,
                workspace_id: ws.clone(),
                resource_id: Some(admin_probe_doc.clone()),
                target_user_id: owner1.clone(),
                workspace_only: false,
                now,
            })
            .await,
        Err(ServerError::PolicyDenied {
            code: "INSUFFICIENT_ROLE_PRIVILEGE",
            ..
        })
    ));
    assert!(
        store
            .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                actor_user_id: owner1.clone(),
                actor_is_global_admin: false,
                workspace_id: ws.clone(),
                resource_id: Some(admin_probe_doc),
                target_user_id: owner1.clone(),
                workspace_only: false,
                now,
            })
            .await
            .unwrap()
    );

    // 3. Sole Owner cannot demote self, cascade-revoke self, or workspace_only-revoke self.
    assert!(matches!(
        store
            .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                actor_is_global_admin: false,
                assignment: WorkspaceRoleAssignment {
                    workspace_id: ws.clone(),
                    resource_id: None,
                    user_id: owner1.clone(),
                    role: WorkspaceRole::Admin,
                    granted_by: owner1.clone(),
                    granted_at: now,
                    revoked_at: None,
                },
            })
            .await,
        Err(ServerError::Conflict {
            code: "LAST_WORKSPACE_OWNER",
            ..
        })
    ));
    for ws_only in [false, true] {
        assert!(matches!(
            store
                .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                    actor_user_id: owner1.clone(),
                    actor_is_global_admin: false,
                    workspace_id: ws.clone(),
                    resource_id: None,
                    target_user_id: owner1.clone(),
                    workspace_only: ws_only,
                    now,
                })
                .await,
            Err(ServerError::Conflict {
                code: "LAST_WORKSPACE_OWNER",
                ..
            })
        ));
    }

    // Sole Owner CAN idempotently re-assign self to Owner and assign/revoke a resource role on self.
    store
        .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
            actor_is_global_admin: false,
            assignment: WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: None,
                user_id: owner1.clone(),
                role: WorkspaceRole::Owner,
                granted_by: owner1.clone(),
                granted_at: now,
                revoked_at: None,
            },
        })
        .await
        .unwrap();
    let doc_res = ResourceId::new("res_self_doc_160_5").unwrap();
    store
        .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
            actor_is_global_admin: false,
            assignment: WorkspaceRoleAssignment {
                workspace_id: ws.clone(),
                resource_id: Some(doc_res.clone()),
                user_id: owner1.clone(),
                role: WorkspaceRole::Editor,
                granted_by: owner1.clone(),
                granted_at: now,
                revoked_at: None,
            },
        })
        .await
        .unwrap();
    assert!(
        store
            .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                actor_user_id: owner1.clone(),
                actor_is_global_admin: false,
                workspace_id: ws.clone(),
                resource_id: Some(doc_res),
                target_user_id: owner1.clone(),
                workspace_only: false,
                now,
            })
            .await
            .unwrap()
    );

    // 4. Reserved manifest IDs rejected on both assign and revoke.
    for manifest_id in [
        veil_core::WORKSPACE_MANIFEST_RESOURCE_ID,
        veil_core::LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let mres = ResourceId::new(manifest_id).unwrap();
        assert!(matches!(
            store
                .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                    actor_is_global_admin: true,
                    assignment: WorkspaceRoleAssignment {
                        workspace_id: ws.clone(),
                        resource_id: Some(mres.clone()),
                        user_id: member.clone(),
                        role: WorkspaceRole::Editor,
                        granted_by: owner1.clone(),
                        granted_at: now,
                        revoked_at: None,
                    },
                })
                .await,
            Err(ServerError::BadRequest {
                code: "RESERVED_MANIFEST_RESOURCE_ID",
                ..
            })
        ));
        assert!(matches!(
            store
                .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                    actor_user_id: owner1.clone(),
                    actor_is_global_admin: true,
                    workspace_id: ws.clone(),
                    resource_id: Some(mres),
                    target_user_id: owner1.clone(),
                    workspace_only: false,
                    now,
                })
                .await,
            Err(ServerError::BadRequest {
                code: "RESERVED_MANIFEST_RESOURCE_ID",
                ..
            })
        ));
    }

    // 5. 20-round Barrier concurrent race: 2 active owners simultaneously demote/revoke themselves.
    for round in 0..20usize {
        let race_ws = WorkspaceId::new(format!("ws_store_race_{round}")).unwrap();
        for uid in [&owner1, &owner2] {
            store
                .assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                    actor_is_global_admin: true,
                    assignment: WorkspaceRoleAssignment {
                        workspace_id: race_ws.clone(),
                        resource_id: None,
                        user_id: uid.clone(),
                        role: WorkspaceRole::Owner,
                        granted_by: uid.clone(),
                        granted_at: now,
                        revoked_at: None,
                    },
                })
                .await
                .unwrap();
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t1 = {
            let st = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            let w = race_ws.clone();
            let u = owner1.clone();
            tokio::spawn(async move {
                b.wait().await;
                st.revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                    actor_user_id: u.clone(),
                    actor_is_global_admin: false,
                    workspace_id: w,
                    resource_id: None,
                    target_user_id: u,
                    workspace_only: false,
                    now,
                })
                .await
            })
        };
        let t2 = {
            let st = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            let w = race_ws.clone();
            let u = owner2.clone();
            tokio::spawn(async move {
                b.wait().await;
                st.assign_role_assignment_atomic(AtomicRoleAssignmentRequest {
                    actor_is_global_admin: false,
                    assignment: WorkspaceRoleAssignment {
                        workspace_id: w,
                        resource_id: None,
                        user_id: u.clone(),
                        role: WorkspaceRole::Admin,
                        granted_by: u,
                        granted_at: now,
                        revoked_at: None,
                    },
                })
                .await
                .map(|_| true)
            })
        };
        let (r1, r2) = tokio::join!(t1, t2);
        let (r1, r2) = (r1.unwrap(), r2.unwrap());
        assert_eq!(usize::from(r1.is_ok()) + usize::from(r2.is_ok()), 1);
        let remaining_owners = store
            .list_role_assignments(&race_ws, false)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.resource_id.is_none() && r.role == WorkspaceRole::Owner)
            .count();
        assert_eq!(remaining_owners, 1);
    }
}

#[tokio::test]
async fn key_rotation_enforces_exact_checked_successor_and_exhaustion_with_zero_side_effects() {
    use veil_server::{
        DevicePublicKeyAlgorithm, DevicePublicKeyRecord, IdentityStore as _,
        WorkspaceRoleAssignment, WorkspaceWrappedDekRecord,
    };

    let (identity, policy, vault) = InMemoryIdentityStore::new_linked_triple(64);
    let now = Utc::now();
    let ws = WorkspaceId::new("ws_step_unit_160_6").unwrap();
    let uid = UserId::new("usr_step_unit_160_6").unwrap();
    let dev = DeviceId::new("dev_step_unit_160_6").unwrap();
    let manifest_res = ResourceId::new(veil_core::WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let doc_res = ResourceId::new("res_doc_step_unit").unwrap();
    let team_res = ResourceId::new("res_team_step_unit").unwrap();
    let max_res = ResourceId::new("res_max_step_unit").unwrap();

    identity
        .create_account(veil_server::store::AccountRecord {
            user_id: uid.clone(),
            username: "step_unit_user".to_owned(),
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
            role: AccountRole::User,
            status: AccountStatus::Active,
            status_changed_at: None,
            credentials_version: 1,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: uid.clone(),
            role: WorkspaceRole::Owner,
            granted_by: uid.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev.clone(),
            user_id: uid.clone(),
            public_key_x25519: valid_x25519_key(0x71),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    // Seed manifest v1, per-device doc v1, team-pool doc v1, and counter-exhausted doc at i32::MAX.
    vault
        .create_resource_with_envelopes(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: manifest_res.clone(),
                current_blob_id: BlobId::new("blob_m_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: uid.clone(),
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
            vec![make_envelope(&ws, &manifest_res, &uid, &dev, 1, 0x11, now)],
        )
        .await
        .unwrap();
    vault
        .create_resource_with_envelopes(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: doc_res.clone(),
                current_blob_id: BlobId::new("blob_d_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: uid.clone(),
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
            vec![make_envelope(&ws, &doc_res, &uid, &dev, 1, 0x12, now)],
        )
        .await
        .unwrap();
    let make_wwd = |res: &ResourceId, kv: u32| WorkspaceWrappedDekRecord {
        wrapped_dek_id: Uuid::new_v4(),
        workspace_id: ws.clone(),
        resource_id: res.clone(),
        key_version: kv,
        wk_version: 1,
        wrap_algorithm: CipherSuite::Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        nonce: [0x21; 12],
        wrapped_dek_ciphertext: vec![0x22; 32],
        integrity_tag: [0x23; 16],
        aad_context: format!("wwd-v{kv}").into_bytes(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    vault
        .create_resource_with_workspace_wrapped_dek(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: team_res.clone(),
                current_blob_id: BlobId::new("blob_t_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: uid.clone(),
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
            make_wwd(&team_res, 1),
            false,
            true,
        )
        .await
        .unwrap();
    vault
        .create_resource_with_workspace_wrapped_dek(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: max_res.clone(),
                current_blob_id: BlobId::new("blob_max").unwrap(),
                current_key_version: i32::MAX as u32,
                classification_tags: vec![],
                created_by: uid.clone(),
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
            make_wwd(&max_res, i32::MAX as u32),
            false,
            true,
        )
        .await
        .unwrap();

    // 1. Non-manifest rotate_resource_keys: jump 1->3 and 1->i32::MAX fail with INVALID_KEY_VERSION_STEP,
    //    rollback 1->1 fails with KEY_VERSION_ROLLBACK, zero side effects.
    for jump in [3u32, i32::MAX as u32] {
        assert!(matches!(
            vault
                .rotate_resource_keys(
                    &ws,
                    &doc_res,
                    BlobId::new(format!("blob_d_jump_{jump}")).unwrap(),
                    jump,
                    None,
                    vec![make_envelope(&ws, &doc_res, &uid, &dev, jump, 0x13, now)],
                    false,
                    now,
                )
                .await,
            Err(ServerError::Conflict {
                code: "INVALID_KEY_VERSION_STEP",
                ..
            })
        ));
    }
    assert!(matches!(
        vault
            .rotate_resource_keys(
                &ws,
                &doc_res,
                BlobId::new("blob_d_rb").unwrap(),
                1,
                None,
                vec![make_envelope(&ws, &doc_res, &uid, &dev, 1, 0x14, now)],
                false,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "KEY_VERSION_ROLLBACK",
            ..
        })
    ));
    let doc_after = vault
        .find_opaque_resource(&ws, &doc_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(doc_after.current_key_version, 1);
    assert_eq!(doc_after.current_blob_id.as_str(), "blob_d_v1");
    assert_eq!(
        vault
            .list_wrapped_envelopes(&ws, &doc_res, None, true)
            .await
            .unwrap()
            .len(),
        1
    );

    // 2. Team-pool rotate_resource_workspace_wrapped_dek: jump 1->3 and 1->i32::MAX fail with INVALID_KEY_VERSION_STEP.
    for jump in [3u32, i32::MAX as u32] {
        assert!(matches!(
            vault
                .rotate_resource_workspace_wrapped_dek(
                    &ws,
                    &team_res,
                    BlobId::new(format!("blob_t_jump_{jump}")).unwrap(),
                    jump,
                    None,
                    true,
                    false,
                    true,
                    make_wwd(&team_res, jump),
                    now,
                )
                .await,
            Err(ServerError::Conflict {
                code: "INVALID_KEY_VERSION_STEP",
                ..
            })
        ));
    }
    let team_after = vault
        .find_opaque_resource(&ws, &team_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(team_after.current_key_version, 1);
    assert_eq!(team_after.current_blob_id.as_str(), "blob_t_v1");

    // 3. Manifest rotate_resource_keys: jump 1->3 fails with INVALID_WK_VERSION_STEP.
    assert!(matches!(
        vault
            .rotate_resource_keys(
                &ws,
                &manifest_res,
                BlobId::new("blob_m_jump").unwrap(),
                3,
                None,
                vec![make_envelope(&ws, &manifest_res, &uid, &dev, 3, 0x15, now)],
                false,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "INVALID_WK_VERSION_STEP",
            ..
        })
    ));

    // 4. Exhaustion at i32::MAX -> BOTH rotation methods return 409 KEY_VERSION_EXHAUSTED with 0 side effects.
    let overflow_ver = (i32::MAX as u32) + 1;
    assert!(matches!(
        vault
            .rotate_resource_keys(
                &ws,
                &max_res,
                BlobId::new("blob_max_ovf1").unwrap(),
                overflow_ver,
                None,
                vec![make_envelope(
                    &ws,
                    &max_res,
                    &uid,
                    &dev,
                    overflow_ver,
                    0x16,
                    now
                )],
                false,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "KEY_VERSION_EXHAUSTED",
            ..
        })
    ));
    assert!(matches!(
        vault
            .rotate_resource_workspace_wrapped_dek(
                &ws,
                &max_res,
                BlobId::new("blob_max_ovf2").unwrap(),
                overflow_ver,
                None,
                true,
                false,
                true,
                make_wwd(&max_res, overflow_ver),
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "KEY_VERSION_EXHAUSTED",
            ..
        })
    ));
    let max_after = vault
        .find_opaque_resource(&ws, &max_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(max_after.current_key_version, i32::MAX as u32);
    assert_eq!(max_after.current_blob_id.as_str(), "blob_max");
}

#[tokio::test]
async fn active_epoch_projection_excludes_historical_epochs_and_detects_current_revoked_classical()
{
    use veil_server::{
        DevicePublicKeyAlgorithm, DevicePublicKeyRecord, IdentityStore as _,
        MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN, WorkspaceRoleAssignment,
    };

    let (identity, policy, vault) = InMemoryIdentityStore::new_linked_triple(64);
    let now = Utc::now();
    let ws = WorkspaceId::new("ws_epoch_proj_160_6").unwrap();
    let manifest_res = ResourceId::new(veil_core::WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let alice = UserId::new("usr_alice_proj").unwrap();
    let bob = UserId::new("usr_bob_proj").unwrap();
    let dev_alice_pq = DeviceId::new("dev_alice_pq_proj").unwrap();
    let dev_bob_classic = DeviceId::new("dev_bob_classic_proj").unwrap();

    for (uid, uname) in [(&alice, "alice_proj"), (&bob, "bob_proj")] {
        identity
            .create_account(veil_server::store::AccountRecord {
                user_id: uid.clone(),
                username: uname.to_owned(),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
    }
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: alice.clone(),
            role: WorkspaceRole::Owner,
            granted_by: alice.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: bob.clone(),
            role: WorkspaceRole::Editor,
            granted_by: alice.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev_alice_pq.clone(),
            user_id: alice.clone(),
            public_key_x25519: valid_x25519_key(0x81),
            public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev_bob_classic.clone(),
            user_id: bob.clone(),
            public_key_x25519: valid_x25519_key(0x82),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    let make_pq_env = |ver: u32| WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: ws.clone(),
        resource_id: manifest_res.clone(),
        recipient_user_id: alice.clone(),
        recipient_device_id: dev_alice_pq.clone(),
        key_version: ver,
        wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: valid_x25519_key(0x83),
        kem_ciphertext: Some(vec![0xBB; MLKEM768_CIPHERTEXT_LEN]),
        nonce: [0x11; 12],
        wrapped_key_ciphertext: vec![0x22; 32],
        integrity_tag: [0x33; 16],
        aad_context: format!("pq-v{ver}").into_bytes(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };

    // v1: classical envelope for Bob + PQ envelope for Alice.
    vault
        .create_resource_with_envelopes(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: manifest_res.clone(),
                current_blob_id: BlobId::new("blob_proj_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: alice.clone(),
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
                make_pq_env(1),
                make_envelope(&ws, &manifest_res, &bob, &dev_bob_classic, 1, 0x84, now),
            ],
        )
        .await
        .unwrap();
    assert!(
        !vault
            .summarize_envelope_epoch_posture(&ws, &manifest_res, 1)
            .await
            .unwrap()
            .all_active_envelopes_pq_hybrid()
    );

    // Revoke Bob's workspace membership before rotating to v2 for Alice only.
    policy
        .revoke_role_assignment(&ws, None, &bob, now)
        .await
        .unwrap();

    // Rotate to v2: pure PQ-hybrid for Alice only (Alice is sole active workspace member).
    // Historical v1 classical MUST be ignored!
    vault
        .rotate_resource_keys(
            &ws,
            &manifest_res,
            BlobId::new("blob_proj_v2").unwrap(),
            2,
            Some(1),
            vec![make_pq_env(2)],
            false,
            now,
        )
        .await
        .unwrap();
    let v2_posture = vault
        .summarize_envelope_epoch_posture(&ws, &manifest_res, 2)
        .await
        .unwrap();
    assert!(v2_posture.all_active_envelopes_pq_hybrid());
    assert_eq!(
        vault
            .list_active_epoch_recipient_user_ids(&ws, &manifest_res, 2)
            .await
            .unwrap(),
        vec![alice.clone()]
    );

    // Add Bob to workspace before v3 rotation so roster includes both Alice & Bob.
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: bob.clone(),
            role: WorkspaceRole::Viewer,
            granted_by: alice.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    // Rotate to v3 with Alice PQ + Bob classical, then REVOKE Bob's classical v3 envelope:
    // v3 posture MUST still detect the revoked classical envelope in v3 (HNDL taint)!
    vault
        .rotate_resource_keys(
            &ws,
            &manifest_res,
            BlobId::new("blob_proj_v3").unwrap(),
            3,
            Some(2),
            vec![
                make_pq_env(3),
                make_envelope(&ws, &manifest_res, &bob, &dev_bob_classic, 3, 0x85, now),
            ],
            false,
            now,
        )
        .await
        .unwrap();
    vault
        .revoke_resource_envelopes(
            &ws,
            &manifest_res,
            Some(&bob),
            Some(&dev_bob_classic),
            Some(3),
            now,
        )
        .await
        .unwrap();
    let v3_posture = vault
        .summarize_envelope_epoch_posture(&ws, &manifest_res, 3)
        .await
        .unwrap();
    assert!(v3_posture.has_active_pq_hybrid);
    assert!(v3_posture.has_any_classical);
    assert!(!v3_posture.all_active_envelopes_pq_hybrid());
    // Active v3 recipients excludes revoked Bob and lists only Alice.
    assert_eq!(
        vault
            .list_active_epoch_recipient_user_ids(&ws, &manifest_res, 3)
            .await
            .unwrap(),
        vec![alice]
    );
}

#[tokio::test]
async fn revoke_device_normalizes_foreign_and_nonexistent_device_errors_for_non_admins() {
    let srv = PolicyVaultTestServer::spawn().await;
    let (_admin_id, admin_access, admin_step_up) = srv
        .provision_actor_with_step_up("admin_dev160@veil.test", "AdminDev!2026", true)
        .await;
    let (alice_id, alice_access, alice_step_up) = srv
        .provision_actor_with_step_up("alice_dev160@veil.test", "AliceDev!2026", false)
        .await;
    let (bob_id, bob_access, bob_step_up) = srv
        .provision_actor_with_step_up("bob_dev160@veil.test", "BobDevice!2026", false)
        .await;

    // Enroll two devices for Alice and revoke one of them.
    for (dev_id, seed) in [
        ("dev_alice_active", 0x91),
        ("dev_alice_already_revoked", 0x92),
    ] {
        let resp = srv
            .client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(&alice_access)
            .header(STEP_UP_HEADER, &alice_step_up)
            .json(&json!({
                "device_id": dev_id,
                "public_key_b64": valid_x25519_b64(seed),
                "label": dev_id,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let alice_self_rev = srv
        .client
        .post(srv.url("/v1/devices/dev_alice_already_revoked/revoke"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(alice_self_rev.status(), StatusCode::OK);

    // As non-admin Bob: nonexistent, foreign active, and foreign revoked MUST return identical
    // 404 Not Found status and byte-for-byte identical JSON response body!
    let mut results = Vec::new();
    for target_dev in [
        "dev_does_not_exist_999",
        "dev_alice_active",
        "dev_alice_already_revoked",
    ] {
        let resp = srv
            .client
            .post(srv.url(&format!("/v1/devices/{target_dev}/revoke")))
            .bearer_auth(&bob_access)
            .header(STEP_UP_HEADER, &bob_step_up)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let raw_bytes = resp.bytes().await.unwrap().to_vec();
        let parsed: Value = serde_json::from_slice(&raw_bytes).unwrap();
        results.push((target_dev, status, raw_bytes, parsed));
    }

    for (target_dev, status, _, parsed) in &results {
        assert_eq!(*status, StatusCode::NOT_FOUND, "target={target_dev}");
        assert_eq!(parsed["error"]["code"], "NOT_FOUND", "target={target_dev}");
    }
    assert_eq!(
        results[0].2, results[1].2,
        "nonexistent vs foreign active device MUST return byte-identical 404 body"
    );
    assert_eq!(
        results[0].2, results[2].2,
        "nonexistent vs foreign revoked device MUST return byte-identical 404 body"
    );

    // Alice's active device MUST remain Active.
    let alice_dev = srv
        .key_vault
        .find_device_key(&DeviceId::new("dev_alice_active").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice_dev.status, DeviceKeyStatus::Active);

    // Private audit trail records Bob's denied attempts uniformly for BOTH foreign devices
    // (DEVICE_OWNERSHIP_MISMATCH) and nonexistent devices (DEVICE_NOT_FOUND) to eliminate
    // asymmetric audit-write timing oracles while preserving distinct internal reasons.
    let entries = srv.audit_store.list_audit_entries(None).await.unwrap();
    verify_audit_chain(&entries).unwrap();
    assert!(entries.iter().any(|e| {
        e.actor_user_id.as_str() == bob_id
            && e.action == "device_revoke"
            && e.decision == "deny"
            && e.reason_code == "DEVICE_OWNERSHIP_MISMATCH"
            && e.actor_device_id.as_deref() == Some("dev_alice_active")
            && e.metadata_json["target_user_id"] == alice_id
    }));
    assert!(entries.iter().any(|e| {
        e.actor_user_id.as_str() == bob_id
            && e.action == "device_revoke"
            && e.decision == "deny"
            && e.reason_code == "DEVICE_NOT_FOUND"
            && e.actor_device_id.as_deref() == Some("dev_does_not_exist_999")
    }));

    // Admin visibility preserved: 404 for nonexistent, 200 OK for revoking Alice's active device!
    let admin_missing = srv
        .client
        .post(srv.url("/v1/devices/dev_does_not_exist_999/revoke"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_missing.status(), StatusCode::NOT_FOUND);

    let admin_revoke = srv
        .client
        .post(srv.url("/v1/devices/dev_alice_active/revoke"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_revoke.status(), StatusCode::OK);
    let admin_body: Value = admin_revoke.json().await.unwrap();
    assert_eq!(admin_body["status"], "revoked");
    assert_eq!(admin_body["user_id"], alice_id);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn verify_caller_active_device_and_register_device_close_foreign_existence_oracles() {
    let srv = PolicyVaultTestServer::spawn_with_config(|cfg| {
        cfg.max_devices_per_user = 1;
    })
    .await;

    let (_alice_id, alice_access, alice_step_up) = srv
        .provision_actor_with_step_up("oracle_alice@veil.test", "OracleAlice!123", false)
        .await;
    let (_bob_id, bob_access, bob_step_up) = srv
        .provision_actor_with_step_up("oracle_bob@veil.test", "OracleBob!123", false)
        .await;

    // Enroll Alice's device and Bob's sole quota slot device.
    let reg_alice = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice_access)
        .header(STEP_UP_HEADER, &alice_step_up)
        .json(&json!({
            "device_id": "dev_oracle_alice_01",
            "public_key_b64": valid_x25519_b64(0x31)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_alice.status(), StatusCode::OK);

    let reg_bob = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .json(&json!({
            "device_id": "dev_oracle_bob_01",
            "public_key_b64": valid_x25519_b64(0x32)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_bob.status(), StatusCode::OK);

    // 1. Bob is at device quota (1/1). Probing Alice's foreign device_id vs a nonexistent
    //    device_id on /v1/devices/enroll MUST both return identical 409 DEVICE_QUOTA_EXCEEDED.
    let probe_foreign_at_quota = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .json(&json!({
            "device_id": "dev_oracle_alice_01",
            "public_key_b64": valid_x25519_b64(0x33)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(probe_foreign_at_quota.status(), StatusCode::CONFLICT);
    let foreign_quota_body: Value = probe_foreign_at_quota.json().await.unwrap();
    assert_eq!(foreign_quota_body["error"]["code"], "DEVICE_QUOTA_EXCEEDED");

    let probe_missing_at_quota = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .json(&json!({
            "device_id": "dev_oracle_nonexistent_99",
            "public_key_b64": valid_x25519_b64(0x34)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(probe_missing_at_quota.status(), StatusCode::CONFLICT);
    let missing_quota_body: Value = probe_missing_at_quota.json().await.unwrap();
    assert_eq!(foreign_quota_body["error"], missing_quota_body["error"]);

    // 2. Across verify_caller_active_device (e.g. GET /v1/keys/envelopes/...),
    //    Bob probing Alice's foreign device_id vs a nonexistent device_id MUST receive
    //    byte-identical 403 DEVICE_ACCESS_DENIED responses while audit logs keep distinct reasons.
    let foreign_get = srv
        .client
        .get(
            srv.url("/v1/keys/envelopes/res_any?workspace_id=ws_any&device_id=dev_oracle_alice_01"),
        )
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(foreign_get.status(), StatusCode::FORBIDDEN);
    let foreign_get_bytes = foreign_get.bytes().await.unwrap().to_vec();
    let foreign_get_json: Value = serde_json::from_slice(&foreign_get_bytes).unwrap();
    assert_eq!(foreign_get_json["error"]["code"], "DEVICE_ACCESS_DENIED");

    let missing_get = srv
        .client
        .get(srv.url(
            "/v1/keys/envelopes/res_any?workspace_id=ws_any&device_id=dev_oracle_nonexistent_99",
        ))
        .bearer_auth(&bob_access)
        .header(STEP_UP_HEADER, &bob_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_get.status(), StatusCode::FORBIDDEN);
    let missing_get_bytes = missing_get.bytes().await.unwrap().to_vec();
    assert_eq!(
        foreign_get_bytes, missing_get_bytes,
        "foreign vs nonexistent device_id on verify_caller_active_device must return identical 403 body"
    );

    let audit = srv.audit_store.list_audit_entries(None).await.unwrap();
    assert!(audit.iter().any(|e| {
        e.reason_code == "DEVICE_OWNERSHIP_MISMATCH"
            && e.actor_device_id.as_deref() == Some("dev_oracle_alice_01")
    }));
    assert!(audit.iter().any(|e| {
        e.reason_code == "DEVICE_NOT_REGISTERED"
            && e.actor_device_id.as_deref() == Some("dev_oracle_nonexistent_99")
    }));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn workspace_wide_cascade_role_revocation_enforces_resource_and_tag_gated_key_revoke_abac() {
    let srv = PolicyVaultTestServer::spawn().await;
    let (_admin_id, admin_access, admin_step_up) = srv
        .provision_actor_with_step_up("cascade_admin@veil.test", "CascadeAdmin!123", true)
        .await;
    let (owner_id, owner_access, owner_step_up) = srv
        .provision_actor_with_step_up("cascade_owner@veil.test", "CascadeOwner!123", false)
        .await;
    let (member_id, member_access, member_step_up) = srv
        .provision_actor_with_step_up("cascade_target@veil.test", "CascadeTarget!123", false)
        .await;

    let ws = WorkspaceId::new("ws_cascade_abac").unwrap();
    let res = ResourceId::new("res_cascade_restricted").unwrap();
    let now = srv.clock.now();

    // Enroll target device.
    let reg = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&member_access)
        .header(STEP_UP_HEADER, &member_step_up)
        .json(&json!({
            "device_id": "dev_cascade_target_01",
            "public_key_b64": valid_x25519_b64(0x41)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::OK);

    // Assign Owner (workspace-level) and Member (workspace-level Viewer + resource-level Editor).
    for (uid, role, rid) in [
        (&owner_id, "owner", None),
        (&member_id, "viewer", None),
        (&member_id, "editor", Some("res_cascade_restricted")),
    ] {
        let mut body = json!({ "user_id": uid, "role": role });
        if let Some(r) = rid {
            body["resource_id"] = json!(r);
        }
        let resp = srv
            .client
            .post(srv.url("/v1/policies/ws_cascade_abac/roles"))
            .bearer_auth(&admin_access)
            .header(STEP_UP_HEADER, &admin_step_up)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Create a restricted-tagged resource and active envelope for Member in ws_cascade_abac.
    let owner_user = UserId::new(&owner_id).unwrap();
    let member_user = UserId::new(&member_id).unwrap();
    let member_dev = DeviceId::new("dev_cascade_target_01").unwrap();
    srv.key_vault
        .create_resource_with_envelopes(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: res.clone(),
                current_blob_id: BlobId::new("blob_cascade_01").unwrap(),
                current_key_version: 1,
                classification_tags: vec!["restricted".to_owned()],
                created_by: owner_user,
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
            vec![make_envelope(
                &ws,
                &res,
                &member_user,
                &member_dev,
                1,
                0x55,
                now,
            )],
        )
        .await
        .unwrap();

    // Add a tag-gated Deny(KeyRevoke) rule on "restricted" resources.
    let add_deny = srv
        .client
        .post(srv.url("/v1/policies/ws_cascade_abac/rules"))
        .bearer_auth(&admin_access)
        .header(STEP_UP_HEADER, &admin_step_up)
        .json(&json!({
            "resource_id": "res_cascade_restricted",
            "effect": "deny",
            "priority": 100,
            "condition": {
                "type": "all",
                "conditions": [
                    { "type": "action_in", "actions": ["key_revoke"] },
                    { "type": "resource_has_any_tag", "tags": ["restricted"] }
                ]
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_deny.status(), StatusCode::CREATED);

    // Owner attempts a workspace-wide cascade revocation (`resource_id = None, workspace_only = false`).
    // MUST fail closed with 403 BEFORE mutating ANY role or revoking ANY envelope!
    let cascade_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_cascade_abac/roles/revoke"))
        .bearer_auth(&owner_access)
        .header(STEP_UP_HEADER, &owner_step_up)
        .json(&json!({
            "user_id": member_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cascade_resp.status(), StatusCode::FORBIDDEN);
    let cascade_err: Value = cascade_resp.json().await.unwrap();
    assert_eq!(cascade_err["error"]["code"], "EXPLICIT_ABAC_DENY");

    // Verify zero roles and zero envelopes were mutated on failed cascade revocation.
    let roles_after = srv
        .policy_store
        .list_user_role_assignments(&ws, &member_user)
        .await
        .unwrap();
    assert_eq!(
        roles_after
            .iter()
            .filter(|r| r.revoked_at.is_none())
            .count(),
        2,
        "workspace and resource roles must remain intact after denied cascade revocation"
    );
    let active_envs_after = srv
        .key_vault
        .list_wrapped_envelopes(&ws, &res, Some(&member_user), true)
        .await
        .unwrap();
    assert_eq!(
        active_envs_after.len(),
        1,
        "restricted resource envelope must remain active after denied cascade revocation"
    );

    // Workspace-only revocation (`workspace_only = true`) does NOT touch resource roles or
    // document envelopes, so it still succeeds while leaving the restricted document intact.
    let ws_only_resp = srv
        .client
        .post(srv.url("/v1/policies/ws_cascade_abac/roles/revoke"))
        .bearer_auth(&owner_access)
        .header(STEP_UP_HEADER, &owner_step_up)
        .json(&json!({
            "user_id": member_id,
            "workspace_only": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ws_only_resp.status(), StatusCode::OK);
    let active_envs_still = srv
        .key_vault
        .list_wrapped_envelopes(&ws, &res, Some(&member_user), true)
        .await
        .unwrap();
    assert_eq!(active_envs_still.len(), 1);
}

#[tokio::test]
async fn in_memory_stale_wkek_and_atomic_manifest_rotation_parity() {
    use veil_server::{
        DevicePublicKeyAlgorithm, DevicePublicKeyRecord, IdentityStore as _,
        MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN, WKEK_STALE_REASON_DEVICE_REVOKED,
        WorkspaceRoleAssignment,
    };

    let (identity, policy, vault) = InMemoryIdentityStore::new_linked_triple(64);
    let now = Utc::now();
    let ws = WorkspaceId::new("ws_mem_s183_parity").unwrap();
    let manifest_res = ResourceId::new(veil_core::WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let alice = UserId::new("usr_mem_s183_alice").unwrap();
    let bob = UserId::new("usr_mem_s183_bob").unwrap();
    let dev_alice = DeviceId::new("dev_mem_s183_alice").unwrap();
    let dev_bob = DeviceId::new("dev_mem_s183_bob").unwrap();

    // 1. validate_opaque_resource_wkek_state rejects inconsistent states on create.
    assert!(matches!(
        vault
            .create_opaque_resource(OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: manifest_res.clone(),
                current_blob_id: BlobId::new("blob_bad_1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: alice.clone(),
                created_at: now,
                updated_at: now,
                wkek_epoch_status: WkekEpochStatus::Active,
                wkek_stale_reason: Some(WKEK_STALE_REASON_DEVICE_REVOKED.to_owned()),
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
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_WKEK_EPOCH_STATE",
            ..
        })
    ));
    assert!(matches!(
        vault
            .create_opaque_resource(OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: manifest_res.clone(),
                current_blob_id: BlobId::new("blob_bad_2").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: alice.clone(),
                created_at: now,
                updated_at: now,
                wkek_epoch_status: WkekEpochStatus::Stale,
                wkek_stale_reason: None,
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
            })
            .await,
        Err(ServerError::BadRequest {
            code: "INVALID_WKEK_EPOCH_STATE",
            ..
        })
    ));

    for (uid, uname) in [(&alice, "mem_s183_alice"), (&bob, "mem_s183_bob")] {
        identity
            .create_account(veil_server::store::AccountRecord {
                user_id: uid.clone(),
                username: uname.to_owned(),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
    }
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: alice.clone(),
            role: WorkspaceRole::Owner,
            granted_by: alice.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    policy
        .upsert_role_assignment(WorkspaceRoleAssignment {
            workspace_id: ws.clone(),
            resource_id: None,
            user_id: bob.clone(),
            role: WorkspaceRole::Viewer,
            granted_by: alice.clone(),
            granted_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev_alice.clone(),
            user_id: alice.clone(),
            public_key_x25519: valid_x25519_key(0x91),
            public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev_bob.clone(),
            user_id: bob.clone(),
            public_key_x25519: valid_x25519_key(0x92),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();

    let make_pq_env = |ver: u32| WrappedKeyEnvelopeRecord {
        envelope_id: Uuid::new_v4(),
        workspace_id: ws.clone(),
        resource_id: manifest_res.clone(),
        recipient_user_id: alice.clone(),
        recipient_device_id: dev_alice.clone(),
        key_version: ver,
        wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        ephemeral_public_key: valid_x25519_key(0x93),
        kem_ciphertext: Some(vec![0xBB; MLKEM768_CIPHERTEXT_LEN]),
        nonce: [0x11; 12],
        wrapped_key_ciphertext: vec![0x22; 32],
        integrity_tag: [0x33; 16],
        aad_context: format!("mem-pq-v{ver}").into_bytes(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };

    vault
        .create_resource_with_envelopes(
            OpaqueResourceRecord {
                workspace_id: ws.clone(),
                resource_id: manifest_res.clone(),
                current_blob_id: BlobId::new("blob_mem_s183_v1").unwrap(),
                current_key_version: 1,
                classification_tags: vec![],
                created_by: alice.clone(),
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
                make_pq_env(1),
                make_envelope(&ws, &manifest_res, &bob, &dev_bob, 1, 0x94, now),
            ],
        )
        .await
        .unwrap();

    // 2. Revoking dev_bob marks manifest stale and returns sorted affected_stale_workspace_ids.
    let dev_rev = vault.revoke_device_key(&dev_bob, now).await.unwrap();
    assert_eq!(dev_rev.affected_stale_workspace_ids, vec![ws.clone()]);
    let epoch = vault
        .find_workspace_wkek_epoch_state(&ws)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(epoch.status, WkekEpochStatus::Stale);
    assert_eq!(
        epoch.stale_reason.as_deref(),
        Some(WKEK_STALE_REASON_DEVICE_REVOKED)
    );

    // 3. update_opaque_resource MUST NEVER clear stale state; store_wrapped_envelope rejects stale manifest.
    let updated = vault
        .update_opaque_resource(OpaqueResourceRecord {
            workspace_id: ws.clone(),
            resource_id: manifest_res.clone(),
            current_blob_id: BlobId::new("blob_mem_s183_v1_upd").unwrap(),
            current_key_version: 1,
            classification_tags: vec![],
            created_by: alice.clone(),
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
    assert_eq!(updated.wkek_epoch_status, WkekEpochStatus::Stale);
    assert!(matches!(
        vault.store_wrapped_envelope(make_pq_env(1)).await,
        Err(ServerError::Conflict {
            code: "WKEK_EPOCH_STALE",
            ..
        })
    ));

    // 4. Atomic manifest rotation resets stale -> active.
    let rot = vault
        .rotate_resource_keys(
            &ws,
            &manifest_res,
            BlobId::new("blob_mem_s183_v2").unwrap(),
            2,
            Some(1),
            vec![make_pq_env(2)],
            true,
            now,
        )
        .await
        .unwrap();
    assert_eq!(rot.resource.wkek_epoch_status, WkekEpochStatus::Active);
    assert!(rot.resource.wkek_stale_reason.is_none());
    assert!(rot.resource.wkek_stale_since.is_none());

    // 4b. Finding 4 error-precedence parity with PostgreSQL: when a manifest rotation batch has
    // BOTH an already-persisted `envelope_id` AND a missing active member device,
    // `ROTATION_ROSTER_INCOMPLETE` MUST precede `ENVELOPE_ALREADY_EXISTS`.
    let dev_bob_2 = DeviceId::new("dev_mem_s183_bob_2").unwrap();
    vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev_bob_2.clone(),
            user_id: bob.clone(),
            public_key_x25519: valid_x25519_key(0x95),
            public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let existing_v2_envelopes = vault
        .list_wrapped_envelopes(&ws, &manifest_res, Some(&alice), true)
        .await
        .unwrap();
    let existing_envelope_id = existing_v2_envelopes[0].envelope_id;
    let mut colliding_incomplete = make_pq_env(3);
    colliding_incomplete.envelope_id = existing_envelope_id;
    assert!(
        matches!(
            vault
                .rotate_resource_keys(
                    &ws,
                    &manifest_res,
                    BlobId::new("blob_mem_s183_v3_precedence").unwrap(),
                    3,
                    Some(2),
                    vec![colliding_incomplete],
                    true,
                    now,
                )
                .await,
            Err(ServerError::Conflict {
                code: "ROTATION_ROSTER_INCOMPLETE",
                ..
            })
        ),
        "InMemory rotate_resource_keys must match PostgreSQL precedence: ROTATION_ROSTER_INCOMPLETE before ENVELOPE_ALREADY_EXISTS"
    );

    // 5. Unlinked InMemoryKeyVaultStore fails closed on manifest create, share, and rotate.
    let unlinked = InMemoryKeyVaultStore::new();
    unlinked
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev_alice.clone(),
            user_id: alice.clone(),
            public_key_x25519: valid_x25519_key(0x91),
            public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
            trust_posture: DeviceTrustPosture::Trusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: None,
            status: DeviceKeyStatus::Active,
            enrolled_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    let unlinked_manifest_rec = OpaqueResourceRecord {
        workspace_id: ws.clone(),
        resource_id: manifest_res.clone(),
        current_blob_id: BlobId::new("blob_unlinked_v1").unwrap(),
        current_key_version: 1,
        classification_tags: vec![],
        created_by: alice.clone(),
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
    assert!(matches!(
        unlinked
            .create_resource_with_envelopes(unlinked_manifest_rec.clone(), vec![make_pq_env(1)])
            .await,
        Err(ServerError::Internal(_))
    ));
    unlinked
        .create_opaque_resource(unlinked_manifest_rec)
        .await
        .unwrap();
    assert!(matches!(
        unlinked
            .store_wrapped_envelopes_batch(&ws, &manifest_res, vec![make_pq_env(1)], true)
            .await,
        Err(ServerError::Internal(_))
    ));
    assert!(matches!(
        unlinked
            .rotate_resource_keys(
                &ws,
                &manifest_res,
                BlobId::new("blob_unlinked_v2").unwrap(),
                2,
                Some(1),
                vec![make_pq_env(2)],
                false,
                now,
            )
            .await,
        Err(ServerError::Internal(_))
    ));
}

#[tokio::test]
async fn in_memory_stale_wkek_lock_hierarchy_and_concurrency_stress() {
    use chrono::TimeDelta;
    use std::time::Duration;
    use veil_server::store::{
        AccountRecord, PasswordRotation, SessionCreationLimits, SessionRecord, StepUpRecord,
    };
    use veil_server::{
        AtomicRoleRevocationRequest, DevicePublicKeyAlgorithm, DevicePublicKeyRecord,
        IdentityStore as _, MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN,
        WorkspaceRoleAssignment, WorkspaceWrappedDekRecord,
    };

    let (identity_raw, policy_raw, vault_raw) = InMemoryIdentityStore::new_linked_triple(64);
    let identity = Arc::new(identity_raw);
    let policy = Arc::new(policy_raw);
    let vault = Arc::new(vault_raw);
    let now = Utc::now();
    let manifest_res = ResourceId::new(veil_core::WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let session_limits = SessionCreationLimits {
        max_active_per_user: 16,
        max_retained_per_user: 32,
    };

    let make_pq = |ws: &WorkspaceId, res: &ResourceId, uid: &UserId, did: &DeviceId, ver: u32| {
        WrappedKeyEnvelopeRecord {
            envelope_id: Uuid::new_v4(),
            workspace_id: ws.clone(),
            resource_id: res.clone(),
            recipient_user_id: uid.clone(),
            recipient_device_id: did.clone(),
            key_version: ver,
            wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            ephemeral_public_key: valid_x25519_key(0xA5),
            kem_ciphertext: Some(vec![0xBB; MLKEM768_CIPHERTEXT_LEN]),
            nonce: [0x15; 12],
            wrapped_key_ciphertext: vec![0x25; 32],
            integrity_tag: [0x35; 16],
            aad_context: format!("mem-stress-v{ver}").into_bytes(),
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        }
    };

    tokio::time::timeout(Duration::from_secs(15), async {
        for round in 0..16u32 {
            let ws_a = WorkspaceId::new(format!("ws_mem_stress_a_{round}")).unwrap();
            let ws_b = WorkspaceId::new(format!("ws_mem_stress_b_{round}")).unwrap();
            let res_doc = ResourceId::new(format!("res_mem_stress_doc_{round}")).unwrap();
            let res_team_doc = ResourceId::new(format!("res_mem_stress_wwd_{round}")).unwrap();

            let alice = UserId::new(format!("usr_mem_stress_alice_{round}")).unwrap();
            let bob = UserId::new(format!("usr_mem_stress_bob_{round}")).unwrap();
            let carol = UserId::new(format!("usr_mem_stress_carol_{round}")).unwrap();

            let dev_alice = DeviceId::new(format!("dev_mem_stress_m_alice_{round}")).unwrap();
            let dev_bob_1 = DeviceId::new(format!("dev_mem_stress_z_bob1_{round}")).unwrap();
            let dev_bob_2 = DeviceId::new(format!("dev_mem_stress_a_bob2_{round}")).unwrap();
            let dev_bob_3 = DeviceId::new(format!("dev_mem_stress_k_bob3_{round}")).unwrap();
            let dev_carol = DeviceId::new(format!("dev_mem_stress_c_carol_{round}")).unwrap();

            for (uid, tag) in [(&alice, "alice"), (&bob, "bob"), (&carol, "carol")] {
                identity
                    .create_account(AccountRecord {
                        user_id: uid.clone(),
                        username: format!("mem_stress_{tag}_{round}"),
                        password_hash:
                            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                        role: AccountRole::User,
                        status: AccountStatus::Active,
                        status_changed_at: None,
                        credentials_version: 1,
                        created_at: now,
                        updated_at: now,
                    })
                    .await
                    .unwrap();
            }

            for (uid, did, seed) in [
                (&alice, &dev_alice, 0x61u8),
                (&bob, &dev_bob_1, 0x62u8),
                (&bob, &dev_bob_2, 0x63u8),
                (&carol, &dev_carol, 0x64u8),
            ] {
                vault
                    .register_device_key(DevicePublicKeyRecord {
                        device_id: did.clone(),
                        user_id: uid.clone(),
                        public_key_x25519: valid_x25519_key(seed),
                        public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                        public_key_ed25519: None,
                        algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                        trust_posture: DeviceTrustPosture::Trusted,
                        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                        label: None,
                        status: DeviceKeyStatus::Active,
                        enrolled_at: now,
                        revoked_at: None,
                    })
                    .await
                    .unwrap();
            }

            // Active device-bound sessions + step-up assertions for Bob's 2 devices.
            let mut bob_sessions = Vec::new();
            for (idx, did) in [&dev_bob_1, &dev_bob_2].into_iter().enumerate() {
                let sid = Uuid::new_v4();
                let mut access_hash = [0u8; 32];
                let mut refresh_hash = [0u8; 32];
                access_hash[0] = u8::try_from(round).unwrap();
                access_hash[1] = u8::try_from(idx + 1).unwrap();
                refresh_hash[0] = u8::try_from(round).unwrap();
                refresh_hash[1] = u8::try_from(idx + 101).unwrap();
                identity
                    .create_session(
                        SessionRecord {
                            session_id: sid,
                            user_id: bob.clone(),
                            device_id: Some(did.clone()),
                            access_token_hash: access_hash,
                            refresh_token_hash: refresh_hash,
                            access_expires_at: now + TimeDelta::hours(1),
                            refresh_expires_at: now + TimeDelta::hours(24),
                            revoked_at: None,
                            created_at: now,
                            last_refreshed_at: None,
                        },
                        1,
                        session_limits,
                    )
                    .await
                    .unwrap();
                let mut su_hash = [0u8; 32];
                su_hash[0] = u8::try_from(round).unwrap();
                su_hash[1] = u8::try_from(idx + 201).unwrap();
                identity
                    .create_step_up_assertion(StepUpRecord {
                        assertion_id: Uuid::new_v4(),
                        session_id: sid,
                        user_id: bob.clone(),
                        token_hash: su_hash,
                        verified_time_step: 100
                            + i64::from(round) * 10
                            + i64::try_from(idx).unwrap(),
                        issued_at: now,
                        expires_at: now + TimeDelta::minutes(10),
                        revoked_at: None,
                    })
                    .await
                    .unwrap();
                bob_sessions.push((sid, access_hash, did.clone()));
            }

            for ws in [&ws_a, &ws_b] {
                for (uid, role) in [(&alice, WorkspaceRole::Owner), (&bob, WorkspaceRole::Editor)] {
                    policy
                        .upsert_role_assignment(WorkspaceRoleAssignment {
                            workspace_id: ws.clone(),
                            resource_id: None,
                            user_id: uid.clone(),
                            role,
                            granted_by: alice.clone(),
                            granted_at: now,
                            revoked_at: None,
                        })
                        .await
                        .unwrap();
                }
            }
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: ws_b.clone(),
                    resource_id: None,
                    user_id: carol.clone(),
                    role: WorkspaceRole::Viewer,
                    granted_by: alice.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();

            // Manifests for ws_a and ws_b (v1) + non-manifest res_doc in ws_a (v1).
            for (ws, blob_tag) in [(&ws_a, "a"), (&ws_b, "b")] {
                vault
                    .create_resource_with_envelopes(
                        OpaqueResourceRecord {
                            workspace_id: ws.clone(),
                            resource_id: manifest_res.clone(),
                            current_blob_id: BlobId::new(format!(
                                "blob_mem_stress_{blob_tag}_{round}_v1"
                            ))
                            .unwrap(),
                            current_key_version: 1,
                            classification_tags: vec![],
                            created_by: alice.clone(),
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
                            make_pq(ws, &manifest_res, &alice, &dev_alice, 1),
                            make_pq(ws, &manifest_res, &bob, &dev_bob_1, 1),
                            make_pq(ws, &manifest_res, &bob, &dev_bob_2, 1),
                        ],
                    )
                    .await
                    .unwrap();
            }
            vault
                .create_resource_with_envelopes(
                    OpaqueResourceRecord {
                        workspace_id: ws_a.clone(),
                        resource_id: res_doc.clone(),
                        current_blob_id: BlobId::new(format!("blob_mem_doc_{round}_v1")).unwrap(),
                        current_key_version: 1,
                        classification_tags: vec![],
                        created_by: alice.clone(),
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
                        make_pq(&ws_a, &res_doc, &alice, &dev_alice, 1),
                        make_pq(&ws_a, &res_doc, &bob, &dev_bob_1, 1),
                        make_pq(&ws_a, &res_doc, &bob, &dev_bob_2, 1),
                    ],
                )
                .await
                .unwrap();

            let barrier = Arc::new(tokio::sync::Barrier::new(9));

            // Task 1: revoke_device_key (spanning ws_a + ws_b)
            let t_rev_dev = {
                let v = Arc::clone(&vault);
                let b = Arc::clone(&barrier);
                let did = dev_bob_1.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    v.revoke_device_key(&did, now).await
                })
            };

            // Task 2: revoke_all_user_keys (spanning ws_a + ws_b)
            let t_rev_all = {
                let v = Arc::clone(&vault);
                let b = Arc::clone(&barrier);
                let uid = bob.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    v.revoke_all_user_keys(&uid, now).await
                })
            };

            // Task 3: register_device_key
            let t_enroll = {
                let v = Arc::clone(&vault);
                let b = Arc::clone(&barrier);
                let uid = bob.clone();
                let did = dev_bob_3.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    v.register_device_key(DevicePublicKeyRecord {
                        device_id: did,
                        user_id: uid,
                        public_key_x25519: valid_x25519_key(0x65),
                        public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                        public_key_ed25519: None,
                        algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                        trust_posture: DeviceTrustPosture::Trusted,
                        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                        label: None,
                        status: DeviceKeyStatus::Active,
                        enrolled_at: now,
                        revoked_at: None,
                    })
                    .await
                })
            };

            // Task 4: rotate_resource_keys (manifest on ws_a, unsorted envelopes)
            let t_rot_manifest = {
                let v = Arc::clone(&vault);
                let b = Arc::clone(&barrier);
                let ws = ws_a.clone();
                let mres = manifest_res.clone();
                let envs = vec![
                    make_pq(&ws_a, &manifest_res, &bob, &dev_bob_1, 2),
                    make_pq(&ws_a, &manifest_res, &alice, &dev_alice, 2),
                    make_pq(&ws_a, &manifest_res, &bob, &dev_bob_2, 2),
                ];
                tokio::spawn(async move {
                    b.wait().await;
                    v.rotate_resource_keys(
                        &ws,
                        &mres,
                        BlobId::new(format!("blob_mem_stress_a_{round}_v2")).unwrap(),
                        2,
                        Some(1),
                        envs,
                        true,
                        now,
                    )
                    .await
                })
            };

            // Task 5: rotate_resource_keys (non-manifest on res_doc, unsorted envelopes)
            let t_rot_doc = {
                let v = Arc::clone(&vault);
                let b = Arc::clone(&barrier);
                let ws = ws_a.clone();
                let doc = res_doc.clone();
                let envs = vec![
                    make_pq(&ws_a, &res_doc, &bob, &dev_bob_2, 2),
                    make_pq(&ws_a, &res_doc, &alice, &dev_alice, 2),
                ];
                tokio::spawn(async move {
                    b.wait().await;
                    v.rotate_resource_keys(
                        &ws,
                        &doc,
                        BlobId::new(format!("blob_mem_doc_{round}_v2")).unwrap(),
                        2,
                        Some(1),
                        envs,
                        true,
                        now,
                    )
                    .await
                })
            };

            // Task 6: store_wrapped_envelopes_batch (manifest on ws_b, enforce_stale_wkek = true)
            let t_share = {
                let v = Arc::clone(&vault);
                let b = Arc::clone(&barrier);
                let ws = ws_b.clone();
                let mres = manifest_res.clone();
                let env = make_pq(&ws_b, &manifest_res, &carol, &dev_carol, 1);
                tokio::spawn(async move {
                    b.wait().await;
                    v.store_wrapped_envelopes_batch(&ws, &mres, vec![env], true)
                        .await
                })
            };

            // Task 7: rotate_password_hash (Bob)
            let t_pwd = {
                let id = Arc::clone(&identity);
                let b = Arc::clone(&barrier);
                let uid = bob.clone();
                let keep_sid = bob_sessions[(round as usize) % 2].0;
                tokio::spawn(async move {
                    b.wait().await;
                    id.rotate_password_hash(PasswordRotation {
                        user_id: uid,
                        expected_credentials_version: 1,
                        new_password_hash:
                            "$argon2id$v=19$m=19456,t=2,p=1$bmV3c2FsdA$bmV3aGFzaA".to_owned(),
                        keep_session_id: keep_sid,
                        step_up_assertion_id: None,
                        now: now + TimeDelta::seconds(1),
                    })
                    .await
                })
            };

            // Task 8: revoke_role_assignment_atomic (workspace-level on ws_b)
            let t_role = {
                let p = Arc::clone(&policy);
                let b = Arc::clone(&barrier);
                let ws = ws_b.clone();
                let target = bob.clone();
                let actor = alice.clone();
                tokio::spawn(async move {
                    b.wait().await;
                    p.revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                        workspace_id: ws,
                        resource_id: None,
                        target_user_id: target,
                        actor_user_id: actor,
                        actor_is_global_admin: false,
                        workspace_only: true,
                        now,
                    })
                    .await
                })
            };

            // Task 9: create_resource_with_workspace_wrapped_dek (ws_a, enforce_stale_wkek = true)
            let t_team_create = {
                let v = Arc::clone(&vault);
                let b = Arc::clone(&barrier);
                let ws = ws_a.clone();
                let doc = res_team_doc.clone();
                let uid = alice.clone();
                tokio::spawn(async move {
                    let rec = OpaqueResourceRecord {
                        workspace_id: ws.clone(),
                        resource_id: doc.clone(),
                        current_blob_id: BlobId::new(format!("blob_mem_wwd_{round}_v1")).unwrap(),
                        current_key_version: 1,
                        classification_tags: vec![],
                        created_by: uid,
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
                    let wwd = WorkspaceWrappedDekRecord {
                        wrapped_dek_id: Uuid::new_v4(),
                        workspace_id: ws,
                        resource_id: doc,
                        key_version: 1,
                        wk_version: 1,
                        wrap_algorithm: CipherSuite::Aes256Gcm,
                        payload_cipher_suite: CipherSuite::Aes256Gcm,
                        nonce: [0x75; 12],
                        wrapped_dek_ciphertext: vec![0x76; 32],
                        integrity_tag: [0x77; 16],
                        aad_context: b"mem-stress-wwd-v1".to_vec(),
                        status: WrappedEnvelopeStatus::Active,
                        created_at: now,
                        revoked_at: None,
                    };
                    b.wait().await;
                    v.create_resource_with_workspace_wrapped_dek(rec, wwd, true, true)
                        .await
                })
            };

            let (
                r_rev_dev,
                r_rev_all,
                r_enroll,
                r_rot_manifest,
                r_rot_doc,
                r_share,
                r_pwd,
                r_role,
                r_team_create,
            ) = tokio::join!(
                t_rev_dev,
                t_rev_all,
                t_enroll,
                t_rot_manifest,
                t_rot_doc,
                t_share,
                t_pwd,
                t_role,
                t_team_create,
            );

            let r_rev_dev = r_rev_dev.unwrap();
            let r_rev_all = r_rev_all.unwrap();
            let r_enroll = r_enroll.unwrap();
            let r_rot_manifest = r_rot_manifest.unwrap();
            let r_rot_doc = r_rot_doc.unwrap();
            let r_share = r_share.unwrap();
            let r_pwd = r_pwd.unwrap();
            let r_role = r_role.unwrap();
            let r_team_create = r_team_create.unwrap();

            assert!(
                r_rev_dev.is_ok(),
                "round {round}: revoke_device_key failed: {r_rev_dev:?}"
            );
            assert!(
                r_rev_all.is_ok(),
                "round {round}: revoke_all_user_keys failed: {r_rev_all:?}"
            );
            assert!(
                r_enroll.is_ok(),
                "round {round}: register_device_key failed: {r_enroll:?}"
            );
            assert!(
                matches!(r_role, Ok(true)),
                "round {round}: revoke_role_assignment_atomic failed: {r_role:?}"
            );
            assert!(
                !matches!(r_rot_manifest, Err(ServerError::Internal(_))),
                "round {round}: unexpected internal error on manifest rotate: {r_rot_manifest:?}"
            );
            assert!(
                !matches!(r_rot_doc, Err(ServerError::Internal(_))),
                "round {round}: unexpected internal error on doc rotate: {r_rot_doc:?}"
            );
            assert!(
                !matches!(r_share, Err(ServerError::Internal(_))),
                "round {round}: unexpected internal error on manifest share: {r_share:?}"
            );
            assert!(
                !matches!(r_pwd, Err(ServerError::Internal(_))),
                "round {round}: unexpected internal error on rotate_password_hash: {r_pwd:?}"
            );
            assert!(
                !matches!(r_team_create, Err(ServerError::Internal(_))),
                "round {round}: unexpected internal error on create_resource_with_workspace_wrapped_dek: {r_team_create:?}"
            );

            // Post-round security invariants:
            // (a) Zero `active` workspace manifests (`ws_a`, `ws_b`) may have any revoked device
            //     holding a `current_key_version` envelope (and in this race both MUST be Stale).
            let bob_devices = vault.list_user_devices(&bob).await.unwrap();
            let revoked_bob_devices: std::collections::HashSet<String> = bob_devices
                .iter()
                .filter(|d| d.status == DeviceKeyStatus::Revoked)
                .map(|d| d.device_id.as_str().to_owned())
                .collect();
            assert!(
                revoked_bob_devices.contains(dev_bob_1.as_str())
                    && revoked_bob_devices.contains(dev_bob_2.as_str()),
                "round {round}: both initial Bob devices must end Revoked"
            );

            for ws in [&ws_a, &ws_b] {
                let manifest = vault
                    .find_opaque_resource(ws, &manifest_res)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    manifest.wkek_epoch_status,
                    WkekEpochStatus::Stale,
                    "round {round}: workspace `{ws}` manifest must never lose stale status"
                );
                if manifest.wkek_epoch_status == WkekEpochStatus::Active {
                    let all_envs = vault
                        .list_wrapped_envelopes(ws, &manifest_res, None, false)
                        .await
                        .unwrap();
                    for env in all_envs
                        .into_iter()
                        .filter(|e| e.key_version == manifest.current_key_version)
                    {
                        let dev = vault
                            .find_device_key(&env.recipient_device_id)
                            .await
                            .unwrap()
                            .unwrap();
                        assert_ne!(
                            dev.status,
                            DeviceKeyStatus::Revoked,
                            "round {round}: active manifest `{ws}` holds envelope for revoked device"
                        );
                    }
                }
            }

            // (b) Zero active envelopes may remain for any revoked device across all resources.
            for (ws, res) in [(&ws_a, &manifest_res), (&ws_a, &res_doc), (&ws_b, &manifest_res)] {
                let active_bob_envs = vault
                    .list_wrapped_envelopes(ws, res, Some(&bob), true)
                    .await
                    .unwrap();
                for env in active_bob_envs {
                    assert!(
                        !revoked_bob_devices.contains(env.recipient_device_id.as_str()),
                        "round {round}: active envelope remained for revoked device `{}` on `{ws}/{res}`",
                        env.recipient_device_id
                    );
                }
            }

            // (c) Zero active sessions may remain bound to any revoked device.
            for (_sid, access_hash, did) in &bob_sessions {
                let sess = identity
                    .find_session_by_access_hash(access_hash)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    sess.revoked_at.is_some(),
                    "round {round}: session bound to revoked device `{did}` remained active"
                );
            }
        }
    })
    .await
    .expect("in_memory_stale_wkek_lock_hierarchy_and_concurrency_stress timed out (possible deadlock)");
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn postgres_migration_0011_stale_wkek_lock_hierarchy_and_concurrency_stress() {
    use chrono::TimeDelta;
    use sqlx::postgres::PgPoolOptions;
    use veil_core::{LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, WORKSPACE_MANIFEST_RESOURCE_ID};
    use veil_server::store::{
        AccountRecord, PasswordRotation, SessionCreationLimits, SessionRecord, StepUpRecord,
    };
    use veil_server::{
        AtomicRoleRevocationRequest, DevicePublicKeyAlgorithm, DevicePublicKeyRecord,
        IdentityStore as _, MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN,
        PostgresIdentityStore, PostgresKeyVaultStore, PostgresPolicyStore,
        WKEK_STALE_REASON_ACCOUNT_REVOKED, WKEK_STALE_REASON_DEVICE_REVOKED,
        WKEK_STALE_REASON_ENVELOPE_REVOKED, WKEK_STALE_REASON_MEMBER_ROLE_REVOKED,
        WorkspaceRoleAssignment, WorkspaceWrappedDekRecord,
    };

    let db_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("VEIL_TEST_DATABASE_URL (or DATABASE_URL) must be set for live PostgreSQL integration test");
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&db_url)
        .await
        .expect("connect to PostgreSQL");

    let id_store = Arc::new(PostgresIdentityStore::new(pool.clone()));
    // 1. Verify migration 0011 applies cleanly AND is 100% idempotent on repeated migrate().
    id_store.migrate().await.expect("first migrate()");
    id_store
        .migrate()
        .await
        .expect("second idempotent migrate()");

    let policy = Arc::new(PostgresPolicyStore::new(pool.clone()));
    let vault = Arc::new(PostgresKeyVaultStore::new(pool.clone()));

    let suffix = Uuid::new_v4().simple().to_string();
    let now = Utc::now();
    let ws_main = WorkspaceId::new(format!("ws_pg11_main_{suffix}")).unwrap();
    let ws_legacy = WorkspaceId::new(format!("ws_pg11_leg_{suffix}")).unwrap();
    let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let legacy_manifest_res = ResourceId::new(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

    // Verify partial index `idx_opaque_resources_stale_wkek` exists in pg_indexes.
    let idx_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
           SELECT 1 FROM pg_indexes \
           WHERE tablename = 'opaque_resources' \
             AND indexname = 'idx_opaque_resources_stale_wkek' \
         )",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        idx_exists,
        "partial index idx_opaque_resources_stale_wkek must exist after migration 0011"
    );

    let owner = UserId::new(format!("usr_pg11_owner_{suffix}")).unwrap();
    let alice = UserId::new(format!("usr_pg11_alice_{suffix}")).unwrap();
    let bob = UserId::new(format!("usr_pg11_bob_{suffix}")).unwrap();
    let carol = UserId::new(format!("usr_pg11_carol_{suffix}")).unwrap();

    for (uid, tag) in [
        (&owner, "owner"),
        (&alice, "alice"),
        (&bob, "bob"),
        (&carol, "carol"),
    ] {
        id_store
            .create_account(veil_server::store::AccountRecord {
                user_id: uid.clone(),
                username: format!("pg11_{tag}_{suffix}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
    }

    // 2. Verify SQL CHECK constraints directly on `opaque_resources`.
    for (bad_status, bad_reason, bad_since, label) in [
        ("unknown_status", None, None, "invalid enum value"),
        ("active", Some("DEVICE_REVOKED"), None, "active with reason"),
        ("active", None, Some(now), "active with since"),
        ("stale", None, Some(now), "stale without reason"),
        ("stale", Some("DEVICE_REVOKED"), None, "stale without since"),
    ] {
        let res = sqlx::query(
            "INSERT INTO opaque_resources \
             (workspace_id, resource_id, current_blob_id, current_key_version, \
              classification_tags_json, created_by, created_at, updated_at, \
              wkek_epoch_status, wkek_stale_reason, wkek_stale_since) \
             VALUES ($1, $2, $3, 1, '[]'::jsonb, $4, $5, $5, $6, $7, $8)",
        )
        .bind(ws_main.as_str())
        .bind(format!("res_chk_{}", Uuid::new_v4().simple()))
        .bind("blob_chk")
        .bind(owner.as_str())
        .bind(now)
        .bind(bad_status)
        .bind(bad_reason)
        .bind(bad_since)
        .execute(&pool)
        .await;
        assert!(
            res.is_err(),
            "PostgreSQL CHECK constraint must reject {label}"
        );
    }

    let dev_owner = DeviceId::new(format!("dev_pg11_owner_{suffix}")).unwrap();
    let dev_alice = DeviceId::new(format!("dev_pg11_alice_{suffix}")).unwrap();
    let dev_bob_classic = DeviceId::new(format!("dev_pg11_bob_c_{suffix}")).unwrap();
    let dev_carol = DeviceId::new(format!("dev_pg11_carol_{suffix}")).unwrap();

    for (uid, did, seed, pq) in [
        (&owner, &dev_owner, 0x31u8, true),
        (&alice, &dev_alice, 0x32u8, true),
        (&bob, &dev_bob_classic, 0x33u8, false),
        (&carol, &dev_carol, 0x34u8, true),
    ] {
        vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: did.clone(),
                user_id: uid.clone(),
                public_key_x25519: valid_x25519_key(seed),
                public_key_mlkem768: pq.then(|| vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                public_key_ed25519: None,
                algorithm: if pq {
                    DevicePublicKeyAlgorithm::X25519MlKem768
                } else {
                    DevicePublicKeyAlgorithm::X25519
                },
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    for ws in [&ws_main, &ws_legacy] {
        for (uid, role) in [
            (&owner, WorkspaceRole::Owner),
            (&alice, WorkspaceRole::Editor),
            (&bob, WorkspaceRole::Viewer),
            (&carol, WorkspaceRole::Viewer),
        ] {
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: ws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role,
                    granted_by: owner.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
    }

    let make_pq = |ws: &WorkspaceId, res: &ResourceId, uid: &UserId, did: &DeviceId, ver: u32| {
        WrappedKeyEnvelopeRecord {
            envelope_id: Uuid::new_v4(),
            workspace_id: ws.clone(),
            resource_id: res.clone(),
            recipient_user_id: uid.clone(),
            recipient_device_id: did.clone(),
            key_version: ver,
            wrap_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            ephemeral_public_key: valid_x25519_key(0x55),
            kem_ciphertext: Some(vec![0xBB; MLKEM768_CIPHERTEXT_LEN]),
            nonce: [0x11; 12],
            wrapped_key_ciphertext: vec![0x22; 32],
            integrity_tag: [0x33; 16],
            aad_context: format!("pg11-pq-v{ver}").into_bytes(),
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        }
    };

    for (ws, mres) in [
        (&ws_main, &manifest_res),
        (&ws_legacy, &legacy_manifest_res),
    ] {
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: ws.clone(),
                    resource_id: mres.clone(),
                    current_blob_id: BlobId::new(format!("blob_{}_v1", ws.as_str())).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(ws, mres, &owner, &dev_owner, 1),
                    make_pq(ws, mres, &alice, &dev_alice, 1),
                    make_envelope(ws, mres, &bob, &dev_bob_classic, 1, 0x56, now),
                    make_pq(ws, mres, &carol, &dev_carol, 1),
                ],
            )
            .await
            .unwrap();
    }

    // 3. Strict PQ rotation blocked by Bob's classical device; incomplete roster rejected.
    assert!(matches!(
        vault
            .rotate_resource_keys(
                &ws_main,
                &manifest_res,
                BlobId::new("blob_pg11_strict_fail").unwrap(),
                2,
                Some(1),
                vec![
                    make_pq(&ws_main, &manifest_res, &owner, &dev_owner, 2),
                    make_pq(&ws_main, &manifest_res, &alice, &dev_alice, 2),
                    make_pq(&ws_main, &manifest_res, &carol, &dev_carol, 2),
                ],
                true,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION",
            ..
        })
    ));
    assert!(matches!(
        vault
            .rotate_resource_keys(
                &ws_main,
                &manifest_res,
                BlobId::new("blob_pg11_inc_fail").unwrap(),
                2,
                Some(1),
                vec![
                    make_pq(&ws_main, &manifest_res, &owner, &dev_owner, 2),
                    make_pq(&ws_main, &manifest_res, &alice, &dev_alice, 2),
                ],
                false,
                now,
            )
            .await,
        Err(ServerError::Conflict {
            code: "ROTATION_ROSTER_INCOMPLETE",
            ..
        })
    ));

    // 4. All 4 PG revocation paths + COALESCE + stale gating + recovery.
    let t1 = now + chrono::TimeDelta::seconds(5);
    let dev_rev = vault.revoke_device_key(&dev_bob_classic, t1).await.unwrap();
    let mut expected_ws = vec![ws_main.clone(), ws_legacy.clone()];
    expected_ws.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    assert_eq!(dev_rev.affected_stale_workspace_ids, expected_ws);
    let state1 = vault
        .find_workspace_wkek_epoch_state(&ws_main)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state1.status, WkekEpochStatus::Stale);
    assert_eq!(
        state1.stale_reason.as_deref(),
        Some(WKEK_STALE_REASON_DEVICE_REVOKED)
    );

    // Second revocation (MEMBER_ROLE_REVOKED) preserves earliest DEVICE_REVOKED reason & timestamp via COALESCE.
    let t2 = now + chrono::TimeDelta::seconds(15);
    assert!(
        policy
            .revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                workspace_id: ws_main.clone(),
                resource_id: None,
                target_user_id: bob.clone(),
                actor_user_id: owner.clone(),
                actor_is_global_admin: false,
                workspace_only: true,
                now: t2,
            })
            .await
            .unwrap()
    );
    let state2 = vault
        .find_workspace_wkek_epoch_state(&ws_main)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        state2.stale_reason.as_deref(),
        Some(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    assert_eq!(state2.stale_since, state1.stale_since);

    // Stale gating blocks team-pool create and manifest share on PG.
    let team_doc = ResourceId::new(format!("res_pg11_team_{suffix}")).unwrap();
    let make_wwd = |res: &ResourceId, kv: u32, wkv: u32| WorkspaceWrappedDekRecord {
        wrapped_dek_id: Uuid::new_v4(),
        workspace_id: ws_main.clone(),
        resource_id: res.clone(),
        key_version: kv,
        wk_version: wkv,
        wrap_algorithm: CipherSuite::Aes256Gcm,
        payload_cipher_suite: CipherSuite::Aes256Gcm,
        nonce: [0x61; 12],
        wrapped_dek_ciphertext: vec![0x62; 32],
        integrity_tag: [0x63; 16],
        aad_context: format!("pg11-wwd-v{kv}-wk{wkv}").into_bytes(),
        status: WrappedEnvelopeStatus::Active,
        created_at: now,
        revoked_at: None,
    };
    assert!(matches!(
        vault
            .create_resource_with_workspace_wrapped_dek(
                OpaqueResourceRecord {
                    workspace_id: ws_main.clone(),
                    resource_id: team_doc.clone(),
                    current_blob_id: BlobId::new("blob_pg11_team_v1").unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                make_wwd(&team_doc, 1, 1),
                false,
                true,
            )
            .await,
        Err(ServerError::Conflict {
            code: "WKEK_EPOCH_STALE",
            ..
        })
    ));

    // Recover ws_main to v2 (strict PQ = true now succeeds since Bob's classical device is revoked!).
    let rot_v2 = vault
        .rotate_resource_keys(
            &ws_main,
            &manifest_res,
            BlobId::new("blob_pg11_m_v2").unwrap(),
            2,
            Some(1),
            vec![
                make_pq(&ws_main, &manifest_res, &owner, &dev_owner, 2),
                make_pq(&ws_main, &manifest_res, &alice, &dev_alice, 2),
                make_pq(&ws_main, &manifest_res, &carol, &dev_carol, 2),
            ],
            true,
            t2,
        )
        .await
        .unwrap();
    assert_eq!(rot_v2.resource.wkek_epoch_status, WkekEpochStatus::Active);
    assert!(rot_v2.resource.wkek_stale_reason.is_none());

    // Direct manifest envelope revocation -> ENVELOPE_REVOKED.
    assert_eq!(
        vault
            .revoke_resource_envelopes(&ws_main, &manifest_res, Some(&carol), None, Some(2), t2)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        vault
            .find_workspace_wkek_epoch_state(&ws_main)
            .await
            .unwrap()
            .unwrap()
            .stale_reason
            .as_deref(),
        Some(WKEK_STALE_REASON_ENVELOPE_REVOKED)
    );

    // Recover ws_main to v3, then revoke Carol's account -> ACCOUNT_REVOKED.
    vault
        .rotate_resource_keys(
            &ws_main,
            &manifest_res,
            BlobId::new("blob_pg11_m_v3").unwrap(),
            3,
            Some(2),
            vec![
                make_pq(&ws_main, &manifest_res, &owner, &dev_owner, 3),
                make_pq(&ws_main, &manifest_res, &alice, &dev_alice, 3),
                make_pq(&ws_main, &manifest_res, &carol, &dev_carol, 3),
            ],
            true,
            t2,
        )
        .await
        .unwrap();
    let acct_rev = vault.revoke_all_user_keys(&carol, t2).await.unwrap();
    assert_eq!(acct_rev.affected_stale_workspace_ids, expected_ws);
    assert_eq!(
        vault
            .find_workspace_wkek_epoch_state(&ws_main)
            .await
            .unwrap()
            .unwrap()
            .stale_reason
            .as_deref(),
        Some(WKEK_STALE_REASON_ACCOUNT_REVOKED)
    );

    // Recover ws_main to v4 (only owner + alice), then test MEMBER_ROLE_REVOKED cleanly.
    policy
        .revoke_role_assignment(&ws_main, None, &carol, t2)
        .await
        .unwrap();
    vault
        .rotate_resource_keys(
            &ws_main,
            &manifest_res,
            BlobId::new("blob_pg11_m_v4").unwrap(),
            4,
            Some(3),
            vec![
                make_pq(&ws_main, &manifest_res, &owner, &dev_owner, 4),
                make_pq(&ws_main, &manifest_res, &alice, &dev_alice, 4),
            ],
            true,
            t2,
        )
        .await
        .unwrap();
    assert!(
        policy
            .revoke_workspace_level_role_only(&ws_main, &alice, t2)
            .await
            .unwrap()
    );
    assert_eq!(
        vault
            .find_workspace_wkek_epoch_state(&ws_main)
            .await
            .unwrap()
            .unwrap()
            .stale_reason
            .as_deref(),
        Some(WKEK_STALE_REASON_MEMBER_ROLE_REVOKED)
    );

    // =========================================================================
    // 5. LIVE POSTGRESQL 16 CONCURRENCY STRESS TESTS (ZERO 40P01 DEADLOCKS!)
    // =========================================================================
    let assert_no_deadlock = |err: &ServerError, ctx: &str| {
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            !msg.contains("deadlock") && !msg.contains("40p01"),
            "{ctx}: PostgreSQL deadlock detected: {err:?}"
        );
    };

    // Race 1: Concurrent revoke_device_key vs rotate_resource_keys(manifest) (10 rounds)
    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r1_{suffix}_{round}")).unwrap();
        let ru = UserId::new(format!("usr_pg11_r1_{suffix}_{round}")).unwrap();
        let rd = DeviceId::new(format!("dev_pg11_r1_{suffix}_{round}")).unwrap();
        id_store
            .create_account(veil_server::store::AccountRecord {
                user_id: ru.clone(),
                username: format!("pg11_r1_{suffix}_{round}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: rd.clone(),
                user_id: ru.clone(),
                public_key_x25519: valid_x25519_key(0x41),
                public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
        for (uid, role) in [(&owner, WorkspaceRole::Owner), (&ru, WorkspaceRole::Viewer)] {
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: rws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role,
                    granted_by: owner.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r1_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws, &manifest_res, &owner, &dev_owner, 1),
                    make_pq(&rws, &manifest_res, &ru, &rd, 1),
                ],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t_rev = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let did = rd.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_device_key(&did, now).await
            })
        };
        let t_rot = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws.clone();
            let mres = manifest_res.clone();
            let e_o = make_pq(&rws, &manifest_res, &owner, &dev_owner, 2);
            let e_u = make_pq(&rws, &manifest_res, &ru, &rd, 2);
            tokio::spawn(async move {
                b.wait().await;
                v.rotate_resource_keys(
                    &ws,
                    &mres,
                    BlobId::new(format!("blob_r1_{round}_v2")).unwrap(),
                    2,
                    Some(1),
                    vec![e_o, e_u],
                    true,
                    now,
                )
                .await
            })
        };
        let (r_rev, r_rot) = tokio::join!(t_rev, t_rot);
        let r_rev = r_rev.unwrap();
        let r_rot = r_rot.unwrap();
        if let Err(ref e) = r_rev {
            assert_no_deadlock(e, "race1 revoke_device_key");
        }
        if let Err(ref e) = r_rot {
            assert_no_deadlock(e, "race1 rotate_resource_keys");
        }
        assert!(
            r_rev.is_ok(),
            "round {round}: revoke_device_key must succeed: {r_rev:?}"
        );
        // Invariant: because `rd` held an envelope in BOTH v1 AND (if rot won) v2, the final
        // manifest state MUST be `Stale` (ZERO lost stale)!
        let final_state = vault
            .find_workspace_wkek_epoch_state(&rws)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            final_state.status,
            WkekEpochStatus::Stale,
            "round {round}: race1 must never lose stale status (rot={r_rot:?})"
        );
    }

    // Race 2: Concurrent revoke_device_key vs store_wrapped_envelopes_batch(manifest) (10 rounds)
    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r2_{suffix}_{round}")).unwrap();
        let ru = UserId::new(format!("usr_pg11_r2_{suffix}_{round}")).unwrap();
        let rd = DeviceId::new(format!("dev_pg11_r2_{suffix}_{round}")).unwrap();
        id_store
            .create_account(veil_server::store::AccountRecord {
                user_id: ru.clone(),
                username: format!("pg11_r2_{suffix}_{round}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: rd.clone(),
                user_id: ru.clone(),
                public_key_x25519: valid_x25519_key(0x42),
                public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
        for (uid, role) in [(&owner, WorkspaceRole::Owner), (&ru, WorkspaceRole::Viewer)] {
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: rws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role,
                    granted_by: owner.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r2_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                vec![make_pq(&rws, &manifest_res, &owner, &dev_owner, 1)],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t_rev = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let did = rd.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_device_key(&did, now).await
            })
        };
        let t_share = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws.clone();
            let mres = manifest_res.clone();
            let env = make_pq(&rws, &manifest_res, &ru, &rd, 1);
            tokio::spawn(async move {
                b.wait().await;
                v.store_wrapped_envelopes_batch(&ws, &mres, vec![env], true)
                    .await
            })
        };
        let (r_rev, r_share) = tokio::join!(t_rev, t_share);
        let r_rev = r_rev.unwrap();
        let r_share = r_share.unwrap();
        if let Err(ref e) = r_rev {
            assert_no_deadlock(e, "race2 revoke_device_key");
        }
        if let Err(ref e) = r_share {
            assert_no_deadlock(e, "race2 store_wrapped_envelopes_batch");
        }
        assert!(r_rev.is_ok());
        // TOCTOU invariant: if share succeeded before revoke, revoke's fixed-point retry MUST
        // have caught `rws` and marked it `Stale` (and revoked the envelope)!
        let final_state = vault
            .find_workspace_wkek_epoch_state(&rws)
            .await
            .unwrap()
            .unwrap();
        if r_share.is_ok() {
            assert_eq!(
                final_state.status,
                WkekEpochStatus::Stale,
                "round {round}: TOCTOU retry must mark newly shared manifest stale"
            );
            let active_for_rd = vault
                .list_active_envelopes_for_device_version(&rws, &manifest_res, &ru, &rd, 1)
                .await
                .unwrap();
            assert_eq!(active_for_rd.len(), 0);
        } else {
            assert!(matches!(
                r_share,
                Err(ServerError::Conflict {
                    code: "DEVICE_KEY_REVOKED" | "WKEK_EPOCH_STALE",
                    ..
                })
            ));
        }
    }

    // Race 3: Concurrent revoke_role_assignment_atomic vs rotate_resource_keys(manifest) (10 rounds)
    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r3_{suffix}_{round}")).unwrap();
        let ru = UserId::new(format!("usr_pg11_r3_{suffix}_{round}")).unwrap();
        let rd = DeviceId::new(format!("dev_pg11_r3_{suffix}_{round}")).unwrap();
        id_store
            .create_account(veil_server::store::AccountRecord {
                user_id: ru.clone(),
                username: format!("pg11_r3_{suffix}_{round}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: rd.clone(),
                user_id: ru.clone(),
                public_key_x25519: valid_x25519_key(0x43),
                public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
        for (uid, role) in [(&owner, WorkspaceRole::Owner), (&ru, WorkspaceRole::Viewer)] {
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: rws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role,
                    granted_by: owner.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r3_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws, &manifest_res, &owner, &dev_owner, 1),
                    make_pq(&rws, &manifest_res, &ru, &rd, 1),
                ],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t_role = {
            let p = Arc::clone(&policy);
            let b = Arc::clone(&barrier);
            let ws = rws.clone();
            let target = ru.clone();
            let actor = owner.clone();
            tokio::spawn(async move {
                b.wait().await;
                p.revoke_role_assignment_atomic(AtomicRoleRevocationRequest {
                    workspace_id: ws,
                    resource_id: None,
                    target_user_id: target,
                    actor_user_id: actor,
                    actor_is_global_admin: false,
                    workspace_only: true,
                    now,
                })
                .await
            })
        };
        let t_rot = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws.clone();
            let mres = manifest_res.clone();
            let e_o = make_pq(&rws, &manifest_res, &owner, &dev_owner, 2);
            let e_u = make_pq(&rws, &manifest_res, &ru, &rd, 2);
            tokio::spawn(async move {
                b.wait().await;
                v.rotate_resource_keys(
                    &ws,
                    &mres,
                    BlobId::new(format!("blob_r3_{round}_v2")).unwrap(),
                    2,
                    Some(1),
                    vec![e_o, e_u],
                    true,
                    now,
                )
                .await
            })
        };
        let (r_role, r_rot) = tokio::join!(t_role, t_rot);
        let r_role = r_role.unwrap();
        let r_rot = r_rot.unwrap();
        if let Err(ref e) = r_role {
            assert_no_deadlock(e, "race3 revoke_role_assignment_atomic");
        }
        if let Err(ref e) = r_rot {
            assert_no_deadlock(e, "race3 rotate_resource_keys");
        }
        assert!(r_role.unwrap());
        // Strict L1->L2 invariant: if role revoke won first, rot MUST fail with RECIPIENT_NOT_IN_WORKSPACE
        // and manifest stays Stale; if rot won first, role revoke subsequently marks v2 Stale!
        let final_state = vault
            .find_workspace_wkek_epoch_state(&rws)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(final_state.status, WkekEpochStatus::Stale);
        if let Err(err) = r_rot {
            assert!(matches!(
                err,
                ServerError::Conflict {
                    code: "RECIPIENT_NOT_IN_WORKSPACE",
                    ..
                }
            ));
        }
    }

    // Race 4: Concurrent revoke_all_user_keys vs register_device_key WITH active workspace
    // manifest, bound session, and step-up assertion (10 rounds)
    let session_limits = SessionCreationLimits {
        max_active_per_user: 16,
        max_retained_per_user: 32,
    };

    // Helper: assert SQL post-race security invariants directly against PostgreSQL 16.
    // 1. ZERO active workspace manifests hold a `current_key_version` envelope for a revoked device.
    // 2. ZERO active envelopes, sessions, or step-up assertions remain for any revoked device.
    let assert_pg_post_race_invariants = |pool: sqlx::PgPool,
                                          ws_ids: Vec<WorkspaceId>,
                                          user_ids: Vec<UserId>,
                                          ctx: String| async move {
        for ws in &ws_ids {
            let active_stale_violations: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT \
                 FROM opaque_resources r \
                 JOIN wrapped_key_envelopes e \
                   ON e.workspace_id = r.workspace_id \
                  AND e.resource_id = r.resource_id \
                  AND e.key_version = r.current_key_version \
                 JOIN device_public_keys d \
                   ON d.device_id = e.recipient_device_id \
                 WHERE r.workspace_id = $1 \
                   AND r.resource_id IN ('res_workspace_manifest', '__workspace_manifest__') \
                   AND r.wkek_epoch_status = 'active' \
                   AND d.status = 'revoked'",
            )
            .bind(ws.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                active_stale_violations, 0,
                "{ctx}: active manifest `{ws}` holds current_key_version envelope for revoked device!"
            );
        }
        for uid in &user_ids {
            let active_revoked_envs: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT \
                 FROM wrapped_key_envelopes e \
                 JOIN device_public_keys d ON d.device_id = e.recipient_device_id \
                 WHERE e.recipient_user_id = $1 \
                   AND e.status = 'active' \
                   AND d.status = 'revoked'",
            )
            .bind(uid.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                active_revoked_envs, 0,
                "{ctx}: active envelope left for revoked device of user `{uid}`!"
            );

            let active_revoked_sessions: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT \
                 FROM sessions s \
                 JOIN device_public_keys d ON d.device_id = s.device_id \
                 WHERE s.user_id = $1 \
                   AND s.revoked_at IS NULL \
                   AND d.status = 'revoked'",
            )
            .bind(uid.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                active_revoked_sessions, 0,
                "{ctx}: active session left bound to revoked device of user `{uid}`!"
            );

            let active_revoked_step_ups: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT \
                 FROM step_up_assertions sa \
                 JOIN sessions s ON s.session_id = sa.session_id \
                 JOIN device_public_keys d ON d.device_id = s.device_id \
                 WHERE sa.user_id = $1 \
                   AND sa.revoked_at IS NULL \
                   AND d.status = 'revoked'",
            )
            .bind(uid.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                active_revoked_step_ups, 0,
                "{ctx}: active step-up assertion left bound to revoked device of user `{uid}`!"
            );
        }
    };

    let seed_bound_session_and_step_up = |id_store: Arc<PostgresIdentityStore>,
                                          uid: UserId,
                                          did: DeviceId,
                                          seed_hi: u8,
                                          seed_lo: u8| async move {
        let sid = Uuid::new_v4();
        let mut access_hash = [0u8; 32];
        let mut refresh_hash = [0u8; 32];
        let mut su_hash = [0u8; 32];
        access_hash[..16].copy_from_slice(sid.as_bytes());
        access_hash[16] = seed_hi;
        access_hash[17] = seed_lo;
        refresh_hash[..16].copy_from_slice(sid.as_bytes());
        refresh_hash[16] = seed_hi.wrapping_add(1);
        refresh_hash[17] = seed_lo;
        su_hash[..16].copy_from_slice(sid.as_bytes());
        su_hash[16] = seed_hi.wrapping_add(2);
        su_hash[17] = seed_lo;
        id_store
            .create_session(
                SessionRecord {
                    session_id: sid,
                    user_id: uid.clone(),
                    device_id: Some(did),
                    access_token_hash: access_hash,
                    refresh_token_hash: refresh_hash,
                    access_expires_at: now + TimeDelta::hours(1),
                    refresh_expires_at: now + TimeDelta::hours(24),
                    revoked_at: None,
                    created_at: now,
                    last_refreshed_at: None,
                },
                1,
                session_limits,
            )
            .await
            .unwrap();
        id_store
            .create_step_up_assertion(StepUpRecord {
                assertion_id: Uuid::new_v4(),
                session_id: sid,
                user_id: uid,
                token_hash: su_hash,
                verified_time_step: 1000 + i64::from(seed_hi) * 256 + i64::from(seed_lo),
                issued_at: now,
                expires_at: now + TimeDelta::minutes(10),
                revoked_at: None,
            })
            .await
            .unwrap();
        sid
    };

    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r4_{suffix}_{round}")).unwrap();
        let ru = UserId::new(format!("usr_pg11_r4_{suffix}_{round}")).unwrap();
        let rd1 = DeviceId::new(format!("dev_pg11_r4_a_{suffix}_{round}")).unwrap();
        let rd2 = DeviceId::new(format!("dev_pg11_r4_b_{suffix}_{round}")).unwrap();
        id_store
            .create_account(AccountRecord {
                user_id: ru.clone(),
                username: format!("pg11_r4_{suffix}_{round}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: rd1.clone(),
                user_id: ru.clone(),
                public_key_x25519: valid_x25519_key(0x44),
                public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
        let _ = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            ru.clone(),
            rd1.clone(),
            4,
            u8::try_from(round).unwrap(),
        )
        .await;
        for (uid, role) in [(&owner, WorkspaceRole::Owner), (&ru, WorkspaceRole::Viewer)] {
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: rws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role,
                    granted_by: owner.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r4_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws, &manifest_res, &owner, &dev_owner, 1),
                    make_pq(&rws, &manifest_res, &ru, &rd1, 1),
                ],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t_rev = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let uid = ru.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_all_user_keys(&uid, now).await
            })
        };
        let t_enroll = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let uid = ru.clone();
            let did = rd2.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.register_device_key(DevicePublicKeyRecord {
                    device_id: did,
                    user_id: uid,
                    public_key_x25519: valid_x25519_key(0x45),
                    public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                    trust_posture: DeviceTrustPosture::Trusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: now,
                    revoked_at: None,
                })
                .await
            })
        };
        let (r_rev, r_enroll) = tokio::join!(t_rev, t_enroll);
        let r_rev = r_rev.unwrap();
        let r_enroll = r_enroll.unwrap();
        if let Err(ref e) = r_rev {
            assert_no_deadlock(e, "race4 revoke_all_user_keys");
        }
        if let Err(ref e) = r_enroll {
            assert_no_deadlock(e, "race4 register_device_key");
        }
        assert!(r_rev.is_ok());
        assert!(r_enroll.is_ok());
        let final_state = vault
            .find_workspace_wkek_epoch_state(&rws)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            final_state.status,
            WkekEpochStatus::Stale,
            "round {round}: race4 must mark active manifest stale"
        );
        assert_pg_post_race_invariants(
            pool.clone(),
            vec![rws],
            vec![ru],
            format!("race4 round {round}"),
        )
        .await;
    }

    // Race 5: Concurrent rotate_resource_keys(manifest) vs create_resource_with_workspace_wrapped_dek (10 rounds)
    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r5_{suffix}_{round}")).unwrap();
        let rdoc = ResourceId::new(format!("res_pg11_r5_doc_{suffix}_{round}")).unwrap();
        policy
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: rws.clone(),
                resource_id: None,
                user_id: owner.clone(),
                role: WorkspaceRole::Owner,
                granted_by: owner.clone(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r5_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                vec![make_pq(&rws, &manifest_res, &owner, &dev_owner, 1)],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t_rot = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws.clone();
            let mres = manifest_res.clone();
            let e_o = make_pq(&rws, &manifest_res, &owner, &dev_owner, 2);
            tokio::spawn(async move {
                b.wait().await;
                v.rotate_resource_keys(
                    &ws,
                    &mres,
                    BlobId::new(format!("blob_r5_{round}_v2")).unwrap(),
                    2,
                    Some(1),
                    vec![e_o],
                    true,
                    now,
                )
                .await
            })
        };
        let t_create = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws.clone();
            let doc = rdoc.clone();
            let uid = owner.clone();
            tokio::spawn(async move {
                let rec = OpaqueResourceRecord {
                    workspace_id: ws.clone(),
                    resource_id: doc.clone(),
                    current_blob_id: BlobId::new(format!("blob_r5_doc_{round}")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: uid,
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
                let wwd = WorkspaceWrappedDekRecord {
                    wrapped_dek_id: Uuid::new_v4(),
                    workspace_id: ws,
                    resource_id: doc,
                    key_version: 1,
                    wk_version: 1,
                    wrap_algorithm: CipherSuite::Aes256Gcm,
                    payload_cipher_suite: CipherSuite::Aes256Gcm,
                    nonce: [0x71; 12],
                    wrapped_dek_ciphertext: vec![0x72; 32],
                    integrity_tag: [0x73; 16],
                    aad_context: b"r5-wwd-v1".to_vec(),
                    status: WrappedEnvelopeStatus::Active,
                    created_at: now,
                    revoked_at: None,
                };
                b.wait().await;
                v.create_resource_with_workspace_wrapped_dek(rec, wwd, true, true)
                    .await
            })
        };
        let (r_rot, r_create) = tokio::join!(t_rot, t_create);
        let r_rot = r_rot.unwrap();
        let r_create = r_create.unwrap();
        if let Err(ref e) = r_rot {
            assert_no_deadlock(e, "race5 rotate_resource_keys");
        }
        if let Err(ref e) = r_create {
            assert_no_deadlock(e, "race5 create_resource_with_workspace_wrapped_dek");
        }
        assert!(r_rot.is_ok());
        if let Err(err) = r_create {
            assert!(matches!(
                err,
                ServerError::Conflict {
                    code: "STALE_WORKSPACE_KEY_VERSION",
                    ..
                }
            ));
        }
    }

    // Race 6: Concurrent revoke_device_key vs rotate_password_hash WITH active device-bound
    // sessions, step-up assertions, and active workspace manifest (10 rounds)
    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r6_{suffix}_{round}")).unwrap();
        let ru = UserId::new(format!("usr_pg11_r6_{suffix}_{round}")).unwrap();
        let rd1 = DeviceId::new(format!("dev_pg11_r6_a_{suffix}_{round}")).unwrap();
        let rd_keep = DeviceId::new(format!("dev_pg11_r6_b_{suffix}_{round}")).unwrap();
        id_store
            .create_account(AccountRecord {
                user_id: ru.clone(),
                username: format!("pg11_r6_{suffix}_{round}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        for (did, seed) in [(&rd1, 0x46u8), (&rd_keep, 0x47u8)] {
            vault
                .register_device_key(DevicePublicKeyRecord {
                    device_id: did.clone(),
                    user_id: ru.clone(),
                    public_key_x25519: valid_x25519_key(seed),
                    public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                    trust_posture: DeviceTrustPosture::Trusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        let sid_rd1 = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            ru.clone(),
            rd1.clone(),
            60,
            u8::try_from(round).unwrap(),
        )
        .await;
        let sid_keep = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            ru.clone(),
            rd_keep.clone(),
            65,
            u8::try_from(round).unwrap(),
        )
        .await;
        for (uid, role) in [(&owner, WorkspaceRole::Owner), (&ru, WorkspaceRole::Editor)] {
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: rws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role,
                    granted_by: owner.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r6_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws, &manifest_res, &owner, &dev_owner, 1),
                    make_pq(&rws, &manifest_res, &ru, &rd1, 1),
                    make_pq(&rws, &manifest_res, &ru, &rd_keep, 1),
                ],
            )
            .await
            .unwrap();

        // Alternate keep_session_id between rd_keep's session (even rounds) and rd1's session (odd rounds)
        // to stress BOTH session-revocation overlap and keep_session_id FOR SHARE overlap.
        let keep_sid = if round % 2 == 0 { sid_keep } else { sid_rd1 };
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t_rev = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let did = rd1.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_device_key(&did, now).await
            })
        };
        let t_pwd = {
            let id = Arc::clone(&id_store);
            let b = Arc::clone(&barrier);
            let uid = ru.clone();
            tokio::spawn(async move {
                b.wait().await;
                id.rotate_password_hash(PasswordRotation {
                    user_id: uid,
                    expected_credentials_version: 1,
                    new_password_hash: "$argon2id$v=19$m=19456,t=2,p=1$cm90YXRlZDE$aGFzaDI"
                        .to_owned(),
                    keep_session_id: keep_sid,
                    step_up_assertion_id: None,
                    now: now + TimeDelta::seconds(1),
                })
                .await
            })
        };
        let (r_rev, r_pwd) = tokio::join!(t_rev, t_pwd);
        let r_rev = r_rev.unwrap();
        let r_pwd = r_pwd.unwrap();
        if let Err(ref e) = r_rev {
            assert_no_deadlock(e, "race6 revoke_device_key");
        }
        if let Err(ref e) = r_pwd {
            assert_no_deadlock(e, "race6 rotate_password_hash");
        }
        assert!(
            r_rev.is_ok(),
            "round {round}: race6 revoke failed: {r_rev:?}"
        );
        if round % 2 == 0 {
            assert!(
                r_pwd.is_ok(),
                "round {round}: race6 rotate_password_hash keeping non-revoked session must succeed: {r_pwd:?}"
            );
        }
        let final_state = vault
            .find_workspace_wkek_epoch_state(&rws)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            final_state.status,
            WkekEpochStatus::Stale,
            "round {round}: race6 manifest must end Stale"
        );
        assert_pg_post_race_invariants(
            pool.clone(),
            vec![rws],
            vec![ru],
            format!("race6 round {round}"),
        )
        .await;
    }

    // Race 7: Concurrent revoke_all_user_keys vs rotate_password_hash WITH active device-bound
    // sessions, step-up assertions, and active workspace manifest (10 rounds)
    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r7_{suffix}_{round}")).unwrap();
        let ru = UserId::new(format!("usr_pg11_r7_{suffix}_{round}")).unwrap();
        let rd1 = DeviceId::new(format!("dev_pg11_r7_a_{suffix}_{round}")).unwrap();
        let rd2 = DeviceId::new(format!("dev_pg11_r7_b_{suffix}_{round}")).unwrap();
        id_store
            .create_account(AccountRecord {
                user_id: ru.clone(),
                username: format!("pg11_r7_{suffix}_{round}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        for (did, seed) in [(&rd1, 0x48u8), (&rd2, 0x49u8)] {
            vault
                .register_device_key(DevicePublicKeyRecord {
                    device_id: did.clone(),
                    user_id: ru.clone(),
                    public_key_x25519: valid_x25519_key(seed),
                    public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                    trust_posture: DeviceTrustPosture::Trusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        let sid1 = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            ru.clone(),
            rd1.clone(),
            70,
            u8::try_from(round).unwrap(),
        )
        .await;
        let _sid2 = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            ru.clone(),
            rd2.clone(),
            75,
            u8::try_from(round).unwrap(),
        )
        .await;
        for (uid, role) in [(&owner, WorkspaceRole::Owner), (&ru, WorkspaceRole::Editor)] {
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: rws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role,
                    granted_by: owner.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r7_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws, &manifest_res, &owner, &dev_owner, 1),
                    make_pq(&rws, &manifest_res, &ru, &rd1, 1),
                    make_pq(&rws, &manifest_res, &ru, &rd2, 1),
                ],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t_rev = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let uid = ru.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_all_user_keys(&uid, now).await
            })
        };
        let t_pwd = {
            let id = Arc::clone(&id_store);
            let b = Arc::clone(&barrier);
            let uid = ru.clone();
            tokio::spawn(async move {
                b.wait().await;
                id.rotate_password_hash(PasswordRotation {
                    user_id: uid,
                    expected_credentials_version: 1,
                    new_password_hash: "$argon2id$v=19$m=19456,t=2,p=1$cm90YXRlZDI$aGFzaDM"
                        .to_owned(),
                    keep_session_id: sid1,
                    step_up_assertion_id: None,
                    now: now + TimeDelta::seconds(1),
                })
                .await
            })
        };
        let (r_rev, r_pwd) = tokio::join!(t_rev, t_pwd);
        let r_rev = r_rev.unwrap();
        let r_pwd = r_pwd.unwrap();
        if let Err(ref e) = r_rev {
            assert_no_deadlock(e, "race7 revoke_all_user_keys");
        }
        if let Err(ref e) = r_pwd {
            assert_no_deadlock(e, "race7 rotate_password_hash");
        }
        assert!(
            r_rev.is_ok(),
            "round {round}: race7 revoke_all_user_keys failed: {r_rev:?}"
        );
        let final_state = vault
            .find_workspace_wkek_epoch_state(&rws)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            final_state.status,
            WkekEpochStatus::Stale,
            "round {round}: race7 manifest must end Stale"
        );
        assert_pg_post_race_invariants(
            pool.clone(),
            vec![rws],
            vec![ru],
            format!("race7 round {round}"),
        )
        .await;
    }

    // Race 8: Concurrent revoke_device_key AND revoke_all_user_keys vs NON-MANIFEST
    // rotate_resource_keys (unsorted/reverse device_id multi-device batch + concurrent
    // non-manifest rotation removing a 2+-device user to stress Level 4 before Level 5
    // AND Level 5 deterministic `ORDER BY envelope_id ASC FOR UPDATE`) (10 rounds)
    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r8_{suffix}_{round}")).unwrap();
        let rdoc1 = ResourceId::new(format!("res_pg11_r8_doc1_{suffix}_{round}")).unwrap();
        let rdoc2 = ResourceId::new(format!("res_pg11_r8_doc2_{suffix}_{round}")).unwrap();
        let ru1 = UserId::new(format!("usr_pg11_r8_u1_{suffix}_{round}")).unwrap();
        let ru2 = UserId::new(format!("usr_pg11_r8_u2_{suffix}_{round}")).unwrap();
        let rd1_z = DeviceId::new(format!("dev_pg11_r8_z1_{suffix}_{round}")).unwrap();
        let rd1_a = DeviceId::new(format!("dev_pg11_r8_a1_{suffix}_{round}")).unwrap();
        let rd2_z = DeviceId::new(format!("dev_pg11_r8_z2_{suffix}_{round}")).unwrap();
        let rd2_a = DeviceId::new(format!("dev_pg11_r8_a2_{suffix}_{round}")).unwrap();

        for (uid, tag) in [(&ru1, "u1"), (&ru2, "u2")] {
            id_store
                .create_account(AccountRecord {
                    user_id: uid.clone(),
                    username: format!("pg11_r8_{tag}_{suffix}_{round}"),
                    password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                    role: AccountRole::User,
                    status: AccountStatus::Active,
                    status_changed_at: None,
                    credentials_version: 1,
                    created_at: now,
                    updated_at: now,
                })
                .await
                .unwrap();
        }
        for (uid, did, seed) in [
            (&ru1, &rd1_z, 0x51u8),
            (&ru1, &rd1_a, 0x52u8),
            (&ru2, &rd2_z, 0x53u8),
            (&ru2, &rd2_a, 0x54u8),
        ] {
            vault
                .register_device_key(DevicePublicKeyRecord {
                    device_id: did.clone(),
                    user_id: uid.clone(),
                    public_key_x25519: valid_x25519_key(seed),
                    public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                    trust_posture: DeviceTrustPosture::Trusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: rdoc1.clone(),
                    current_blob_id: BlobId::new(format!("blob_r8_d1_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws, &rdoc1, &owner, &dev_owner, 1),
                    make_pq(&rws, &rdoc1, &ru1, &rd1_z, 1),
                    make_pq(&rws, &rdoc1, &ru1, &rd1_a, 1),
                    make_pq(&rws, &rdoc1, &ru2, &rd2_z, 1),
                    make_pq(&rws, &rdoc1, &ru2, &rd2_a, 1),
                ],
            )
            .await
            .unwrap();
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: rdoc2.clone(),
                    current_blob_id: BlobId::new(format!("blob_r8_d2_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws, &rdoc2, &owner, &dev_owner, 1),
                    make_pq(&rws, &rdoc2, &ru2, &rd2_z, 1),
                    make_pq(&rws, &rdoc2, &ru2, &rd2_a, 1),
                ],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let t_rev_dev = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let did = rd1_z.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_device_key(&did, now).await
            })
        };
        let t_rev_all = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let uid = ru2.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_all_user_keys(&uid, now).await
            })
        };
        // Non-manifest rotation on rdoc1 with deliberately reverse/unsorted device_ids, targeting
        // ru1's devices while removing 2-device user ru2!
        let t_rot_doc1 = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws.clone();
            let doc = rdoc1.clone();
            let envs = vec![
                make_pq(&rws, &rdoc1, &ru1, &rd1_z, 2),
                make_pq(&rws, &rdoc1, &owner, &dev_owner, 2),
                make_pq(&rws, &rdoc1, &ru1, &rd1_a, 2),
            ];
            tokio::spawn(async move {
                b.wait().await;
                v.rotate_resource_keys(
                    &ws,
                    &doc,
                    BlobId::new(format!("blob_r8_d1_{round}_v2")).unwrap(),
                    2,
                    Some(1),
                    envs,
                    true,
                    now,
                )
                .await
            })
        };
        // Concurrent non-manifest rotation on rdoc2 removing 2-device user ru2 (collides directly
        // at Level 5 UPDATE wrapped_key_envelopes with revoke_all_user_keys(ru2)!).
        let t_rot_doc2 = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws.clone();
            let doc = rdoc2.clone();
            let envs = vec![make_pq(&rws, &rdoc2, &owner, &dev_owner, 2)];
            tokio::spawn(async move {
                b.wait().await;
                v.rotate_resource_keys(
                    &ws,
                    &doc,
                    BlobId::new(format!("blob_r8_d2_{round}_v2")).unwrap(),
                    2,
                    Some(1),
                    envs,
                    true,
                    now,
                )
                .await
            })
        };

        let (r_rev_dev, r_rev_all, r_rot1, r_rot2) =
            tokio::join!(t_rev_dev, t_rev_all, t_rot_doc1, t_rot_doc2);
        let r_rev_dev = r_rev_dev.unwrap();
        let r_rev_all = r_rev_all.unwrap();
        let r_rot1 = r_rot1.unwrap();
        let r_rot2 = r_rot2.unwrap();
        if let Err(ref e) = r_rev_dev {
            assert_no_deadlock(e, "race8 revoke_device_key");
        }
        if let Err(ref e) = r_rev_all {
            assert_no_deadlock(e, "race8 revoke_all_user_keys");
        }
        if let Err(ref e) = r_rot1 {
            assert_no_deadlock(e, "race8 non-manifest rotate rdoc1");
        }
        if let Err(ref e) = r_rot2 {
            assert_no_deadlock(e, "race8 non-manifest rotate rdoc2");
        }
        assert!(r_rev_dev.is_ok());
        assert!(r_rev_all.is_ok());
        assert!(r_rot2.is_ok());
        assert_pg_post_race_invariants(
            pool.clone(),
            vec![],
            vec![ru1, ru2],
            format!("race8 round {round}"),
        )
        .await;
    }

    // Race 9: Concurrent revoke_device_key vs register_device_key WITH active workspace manifest,
    // bound session, and step-up assertion (10 rounds)
    for round in 0..10u32 {
        let rws = WorkspaceId::new(format!("ws_pg11_r9_{suffix}_{round}")).unwrap();
        let ru = UserId::new(format!("usr_pg11_r9_{suffix}_{round}")).unwrap();
        let rd1 = DeviceId::new(format!("dev_pg11_r9_a_{suffix}_{round}")).unwrap();
        let rd2 = DeviceId::new(format!("dev_pg11_r9_b_{suffix}_{round}")).unwrap();
        id_store
            .create_account(AccountRecord {
                user_id: ru.clone(),
                username: format!("pg11_r9_{suffix}_{round}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: rd1.clone(),
                user_id: ru.clone(),
                public_key_x25519: valid_x25519_key(0x55),
                public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Trusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();
        let _ = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            ru.clone(),
            rd1.clone(),
            90,
            u8::try_from(round).unwrap(),
        )
        .await;
        for (uid, role) in [(&owner, WorkspaceRole::Owner), (&ru, WorkspaceRole::Viewer)] {
            policy
                .upsert_role_assignment(WorkspaceRoleAssignment {
                    workspace_id: rws.clone(),
                    resource_id: None,
                    user_id: uid.clone(),
                    role,
                    granted_by: owner.clone(),
                    granted_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r9_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws, &manifest_res, &owner, &dev_owner, 1),
                    make_pq(&rws, &manifest_res, &ru, &rd1, 1),
                ],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let t_rev = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let did = rd1.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_device_key(&did, now).await
            })
        };
        let t_enroll = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let uid = ru.clone();
            let did = rd2.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.register_device_key(DevicePublicKeyRecord {
                    device_id: did,
                    user_id: uid,
                    public_key_x25519: valid_x25519_key(0x56),
                    public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                    trust_posture: DeviceTrustPosture::Trusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: now,
                    revoked_at: None,
                })
                .await
            })
        };
        let (r_rev, r_enroll) = tokio::join!(t_rev, t_enroll);
        let r_rev = r_rev.unwrap();
        let r_enroll = r_enroll.unwrap();
        if let Err(ref e) = r_rev {
            assert_no_deadlock(e, "race9 revoke_device_key");
        }
        if let Err(ref e) = r_enroll {
            assert_no_deadlock(e, "race9 register_device_key");
        }
        assert!(r_rev.is_ok());
        assert!(r_enroll.is_ok());
        let final_state = vault
            .find_workspace_wkek_epoch_state(&rws)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            final_state.status,
            WkekEpochStatus::Stale,
            "round {round}: race9 manifest must end Stale"
        );
        assert_pg_post_race_invariants(
            pool.clone(),
            vec![rws],
            vec![ru],
            format!("race9 round {round}"),
        )
        .await;
    }

    // Race 10: Concurrent revoke_all_user_keys vs rotate_resource_keys(manifest) AND
    // store_wrapped_envelopes_batch(manifest) WITH active workspace manifests (10 rounds)
    for round in 0..10u32 {
        let rws_rot = WorkspaceId::new(format!("ws_pg11_r10_rot_{suffix}_{round}")).unwrap();
        let rws_share = WorkspaceId::new(format!("ws_pg11_r10_shr_{suffix}_{round}")).unwrap();
        let ru = UserId::new(format!("usr_pg11_r10_{suffix}_{round}")).unwrap();
        let rd1 = DeviceId::new(format!("dev_pg11_r10_z_{suffix}_{round}")).unwrap();
        let rd2 = DeviceId::new(format!("dev_pg11_r10_a_{suffix}_{round}")).unwrap();
        id_store
            .create_account(AccountRecord {
                user_id: ru.clone(),
                username: format!("pg11_r10_{suffix}_{round}"),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                status_changed_at: None,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        for (did, seed) in [(&rd1, 0x57u8), (&rd2, 0x58u8)] {
            vault
                .register_device_key(DevicePublicKeyRecord {
                    device_id: did.clone(),
                    user_id: ru.clone(),
                    public_key_x25519: valid_x25519_key(seed),
                    public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                    trust_posture: DeviceTrustPosture::Trusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        let _ = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            ru.clone(),
            rd1.clone(),
            100,
            u8::try_from(round).unwrap(),
        )
        .await;
        let _ = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            ru.clone(),
            rd2.clone(),
            105,
            u8::try_from(round).unwrap(),
        )
        .await;

        for ws in [&rws_rot, &rws_share] {
            for (uid, role) in [(&owner, WorkspaceRole::Owner), (&ru, WorkspaceRole::Viewer)] {
                policy
                    .upsert_role_assignment(WorkspaceRoleAssignment {
                        workspace_id: ws.clone(),
                        resource_id: None,
                        user_id: uid.clone(),
                        role,
                        granted_by: owner.clone(),
                        granted_at: now,
                        revoked_at: None,
                    })
                    .await
                    .unwrap();
            }
        }
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws_rot.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r10_rot_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&rws_rot, &manifest_res, &owner, &dev_owner, 1),
                    make_pq(&rws_rot, &manifest_res, &ru, &rd1, 1),
                ],
            )
            .await
            .unwrap();
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: rws_share.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r10_shr_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                vec![make_pq(&rws_share, &manifest_res, &owner, &dev_owner, 1)],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let t_rev_all = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let uid = ru.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_all_user_keys(&uid, now).await
            })
        };
        let t_rot = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws_rot.clone();
            let mres = manifest_res.clone();
            let envs = vec![
                make_pq(&rws_rot, &manifest_res, &ru, &rd1, 2),
                make_pq(&rws_rot, &manifest_res, &owner, &dev_owner, 2),
                make_pq(&rws_rot, &manifest_res, &ru, &rd2, 2),
            ];
            tokio::spawn(async move {
                b.wait().await;
                v.rotate_resource_keys(
                    &ws,
                    &mres,
                    BlobId::new(format!("blob_r10_rot_{round}_v2")).unwrap(),
                    2,
                    Some(1),
                    envs,
                    true,
                    now,
                )
                .await
            })
        };
        let t_share = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = rws_share.clone();
            let mres = manifest_res.clone();
            let env = make_pq(&rws_share, &manifest_res, &ru, &rd2, 1);
            tokio::spawn(async move {
                b.wait().await;
                v.store_wrapped_envelopes_batch(&ws, &mres, vec![env], true)
                    .await
            })
        };

        let (r_rev_all, r_rot, r_share) = tokio::join!(t_rev_all, t_rot, t_share);
        let r_rev_all = r_rev_all.unwrap();
        let r_rot = r_rot.unwrap();
        let r_share = r_share.unwrap();
        if let Err(ref e) = r_rev_all {
            assert_no_deadlock(e, "race10 revoke_all_user_keys");
        }
        if let Err(ref e) = r_rot {
            assert_no_deadlock(e, "race10 rotate_resource_keys");
        }
        if let Err(ref e) = r_share {
            assert_no_deadlock(e, "race10 store_wrapped_envelopes_batch");
        }
        assert!(
            r_rev_all.is_ok(),
            "round {round}: race10 revoke_all_user_keys failed: {r_rev_all:?}"
        );

        let rot_state = vault
            .find_workspace_wkek_epoch_state(&rws_rot)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            rot_state.status,
            WkekEpochStatus::Stale,
            "round {round}: race10 rws_rot must end Stale (rot={r_rot:?})"
        );
        let share_state = vault
            .find_workspace_wkek_epoch_state(&rws_share)
            .await
            .unwrap()
            .unwrap();
        if r_share.is_ok() {
            assert_eq!(
                share_state.status,
                WkekEpochStatus::Stale,
                "round {round}: race10 revoke_all_user_keys TOCTOU retry must mark newly shared rws_share Stale"
            );
        }
        assert_pg_post_race_invariants(
            pool.clone(),
            vec![rws_rot, rws_share],
            vec![ru],
            format!("race10 round {round}"),
        )
        .await;
    }

    // Race 11: Overlapping multi-workspace `[ws_a, ws_b]` concurrent revocations —
    // `revoke_device_key` + `revoke_all_user_keys` touching BOTH `ws_a` and `ws_b` (provisioned
    // in opposite envelope creation orders) raced simultaneously with manifest
    // `rotate_resource_keys` on `ws_a` and `store_wrapped_envelopes_batch` on `ws_b` (10 rounds).
    // Proves Level 2 `workspace_id ASC` sorting eliminates cross-workspace AB-BA deadlocks!
    for round in 0..10u32 {
        let ws_a = WorkspaceId::new(format!("ws_pg11_r11_a_{suffix}_{round}")).unwrap();
        let ws_b = WorkspaceId::new(format!("ws_pg11_r11_b_{suffix}_{round}")).unwrap();
        let u1 = UserId::new(format!("usr_pg11_r11_u1_{suffix}_{round}")).unwrap();
        let u2 = UserId::new(format!("usr_pg11_r11_u2_{suffix}_{round}")).unwrap();
        let u3 = UserId::new(format!("usr_pg11_r11_u3_{suffix}_{round}")).unwrap();
        let d1 = DeviceId::new(format!("dev_pg11_r11_d1_{suffix}_{round}")).unwrap();
        let d2_a = DeviceId::new(format!("dev_pg11_r11_d2a_{suffix}_{round}")).unwrap();
        let d2_b = DeviceId::new(format!("dev_pg11_r11_d2b_{suffix}_{round}")).unwrap();
        let d3 = DeviceId::new(format!("dev_pg11_r11_d3_{suffix}_{round}")).unwrap();

        for (uid, tag) in [(&u1, "u1"), (&u2, "u2"), (&u3, "u3")] {
            id_store
                .create_account(AccountRecord {
                    user_id: uid.clone(),
                    username: format!("pg11_r11_{tag}_{suffix}_{round}"),
                    password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0$aGFzaA".to_owned(),
                    role: AccountRole::User,
                    status: AccountStatus::Active,
                    status_changed_at: None,
                    credentials_version: 1,
                    created_at: now,
                    updated_at: now,
                })
                .await
                .unwrap();
        }
        for (uid, did, seed) in [
            (&u1, &d1, 0x59u8),
            (&u2, &d2_a, 0x5Au8),
            (&u2, &d2_b, 0x5Bu8),
            (&u3, &d3, 0x5Cu8),
        ] {
            vault
                .register_device_key(DevicePublicKeyRecord {
                    device_id: did.clone(),
                    user_id: uid.clone(),
                    public_key_x25519: valid_x25519_key(seed),
                    public_key_mlkem768: Some(vec![0xAA; MLKEM768_PUBLIC_KEY_LEN]),
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                    trust_posture: DeviceTrustPosture::Trusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: now,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        let _ = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            u1.clone(),
            d1.clone(),
            110,
            u8::try_from(round).unwrap(),
        )
        .await;
        let _ = seed_bound_session_and_step_up(
            Arc::clone(&id_store),
            u2.clone(),
            d2_a.clone(),
            115,
            u8::try_from(round).unwrap(),
        )
        .await;

        for ws in [&ws_a, &ws_b] {
            for (uid, role) in [
                (&owner, WorkspaceRole::Owner),
                (&u1, WorkspaceRole::Editor),
                (&u2, WorkspaceRole::Editor),
            ] {
                policy
                    .upsert_role_assignment(WorkspaceRoleAssignment {
                        workspace_id: ws.clone(),
                        resource_id: None,
                        user_id: uid.clone(),
                        role,
                        granted_by: owner.clone(),
                        granted_at: now,
                        revoked_at: None,
                    })
                    .await
                    .unwrap();
            }
        }
        policy
            .upsert_role_assignment(WorkspaceRoleAssignment {
                workspace_id: ws_b.clone(),
                resource_id: None,
                user_id: u3.clone(),
                role: WorkspaceRole::Viewer,
                granted_by: owner.clone(),
                granted_at: now,
                revoked_at: None,
            })
            .await
            .unwrap();

        // Provision ws_a and ws_b manifests in opposite envelope creation orders!
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: ws_a.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r11_a_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&ws_a, &manifest_res, &owner, &dev_owner, 1),
                    make_pq(&ws_a, &manifest_res, &u1, &d1, 1),
                    make_pq(&ws_a, &manifest_res, &u2, &d2_a, 1),
                    make_pq(&ws_a, &manifest_res, &u2, &d2_b, 1),
                ],
            )
            .await
            .unwrap();
        vault
            .create_resource_with_envelopes(
                OpaqueResourceRecord {
                    workspace_id: ws_b.clone(),
                    resource_id: manifest_res.clone(),
                    current_blob_id: BlobId::new(format!("blob_r11_b_{round}_v1")).unwrap(),
                    current_key_version: 1,
                    classification_tags: vec![],
                    created_by: owner.clone(),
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
                    make_pq(&ws_b, &manifest_res, &u2, &d2_b, 1),
                    make_pq(&ws_b, &manifest_res, &u2, &d2_a, 1),
                    make_pq(&ws_b, &manifest_res, &u1, &d1, 1),
                    make_pq(&ws_b, &manifest_res, &owner, &dev_owner, 1),
                ],
            )
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let t_rev_dev = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let did = d1.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_device_key(&did, now).await
            })
        };
        let t_rev_all = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let uid = u2.clone();
            tokio::spawn(async move {
                b.wait().await;
                v.revoke_all_user_keys(&uid, now).await
            })
        };
        let t_rot_a = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = ws_a.clone();
            let mres = manifest_res.clone();
            let envs = vec![
                make_pq(&ws_a, &manifest_res, &u2, &d2_b, 2),
                make_pq(&ws_a, &manifest_res, &u1, &d1, 2),
                make_pq(&ws_a, &manifest_res, &owner, &dev_owner, 2),
                make_pq(&ws_a, &manifest_res, &u2, &d2_a, 2),
            ];
            tokio::spawn(async move {
                b.wait().await;
                v.rotate_resource_keys(
                    &ws,
                    &mres,
                    BlobId::new(format!("blob_r11_a_{round}_v2")).unwrap(),
                    2,
                    Some(1),
                    envs,
                    true,
                    now,
                )
                .await
            })
        };
        let t_share_b = {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            let ws = ws_b.clone();
            let mres = manifest_res.clone();
            let env = make_pq(&ws_b, &manifest_res, &u3, &d3, 1);
            tokio::spawn(async move {
                b.wait().await;
                v.store_wrapped_envelopes_batch(&ws, &mres, vec![env], true)
                    .await
            })
        };

        let (r_rev_dev, r_rev_all, r_rot_a, r_share_b) =
            tokio::join!(t_rev_dev, t_rev_all, t_rot_a, t_share_b);
        let r_rev_dev = r_rev_dev.unwrap();
        let r_rev_all = r_rev_all.unwrap();
        let r_rot_a = r_rot_a.unwrap();
        let r_share_b = r_share_b.unwrap();
        if let Err(ref e) = r_rev_dev {
            assert_no_deadlock(e, "race11 revoke_device_key");
        }
        if let Err(ref e) = r_rev_all {
            assert_no_deadlock(e, "race11 revoke_all_user_keys");
        }
        if let Err(ref e) = r_rot_a {
            assert_no_deadlock(e, "race11 rotate_resource_keys(ws_a)");
        }
        if let Err(ref e) = r_share_b {
            assert_no_deadlock(e, "race11 store_wrapped_envelopes_batch(ws_b)");
        }
        assert!(
            r_rev_dev.is_ok(),
            "round {round}: race11 revoke_device_key failed: {r_rev_dev:?}"
        );
        assert!(
            r_rev_all.is_ok(),
            "round {round}: race11 revoke_all_user_keys failed: {r_rev_all:?}"
        );

        for ws in [&ws_a, &ws_b] {
            let st = vault
                .find_workspace_wkek_epoch_state(ws)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                st.status,
                WkekEpochStatus::Stale,
                "round {round}: race11 overlapping workspace `{ws}` must end Stale"
            );
        }
        assert_pg_post_race_invariants(
            pool.clone(),
            vec![ws_a, ws_b],
            vec![u1, u2],
            format!("race11 round {round}"),
        )
        .await;
    }
}
