//! End-to-end `InMemory` HTTP and live PostgreSQL 16 integration tests for
//! ADR-005 Story 1 (GitHub Issue #182):
//! - Migration `0010_dpop_and_session_device_binding.sql`
//! - `DpopNonceStore` (`InMemoryDpopNonceStore` & `PostgresDpopNonceStore`)
//! - `require_device_pop` Axum middleware & `POST /v1/devices/enroll` inline self-PoP
//! - Verification-before-insertion `DoS` protection (forged sig never consumes nonce capacity)
//! - Duplicate auth/`DPoP` header fail-closed rejection (`401 DPOP_PROOF_INVALID`)
//! - RFC 3986 path+query canonicalization, body byte mutation, and clock skew (`server_time_utc` + `Date`)
//! - Phase 2 one-way downgrade ratchet (all 3 triggers) + legacy v1/v2 compatibility when `false`
//! - `POST /v1/auth/refresh` (empty Bearer hash + raw body hash, verified before rotation) and
//!   `POST /v1/auth/rotate-credentials` `DPoP` enforcement
//! - Deadlock-free `sessions.device_id` binding & atomic device revocation cascade
//! - `verify_caller_active_device` (`403 DPOP_DEVICE_MISMATCH`) & ALL THREE ABAC device posture
//!   sites (`authorize_workspace_role_manager`, `execute_role_revocation`, and cascade loop)
//! - Live PostgreSQL 16 concurrency deadlock stress test (zero `40P01` deadlocks).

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
use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::Row as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_core::crypto::{
    CipherSuite, ClientKeyPair, Ed25519Signature, Ed25519SigningKey, EnvelopeScope,
    KeyWrapAlgorithm, MemoryLockPolicy, WrapOptions, generate_symmetric_key, sha256_digest,
    wrap_key_with_options,
};
use veil_core::dpop::{
    DEVICE_ID_HEADER, DEVICE_SELF_POP_KEM_ALG_X25519, DPOP_HEADER, DPOP_NONCE_LEN,
    build_device_self_pop_transcript, build_http_dpop_transcript, canonicalize_dpop_path_and_query,
    encode_b64url_nopad, format_dpop_proof_header,
};
use veil_core::{DeviceId, UserId};
use veil_server::store::{SessionRecord, SessionRotation, StepUpRecord};
use veil_server::{
    AbacCondition, AbacEffect, AccountRole, AccountStatus, AppState, Argon2Config, Clock as _,
    DEVICE_ID_HEADER as SRV_DEV_HDR, DPOP_HEADER as SRV_DPOP_HDR, DeviceKeyStatus,
    DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture, DpopNonceStore,
    ExchangeSessionManager, HardwareIsolationPosture, IdentityStore as _, InMemoryAuditStore,
    InMemoryDpopNonceStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    KeyVaultStore as _, PasswordRotation, PolicyAction, PostgresDpopNonceStore,
    PostgresIdentityStore, PostgresKeyVaultStore, STEP_UP_HEADER, ServerConfig, ServerError,
    SessionCreationLimits, TestClock, build_router,
};

const TEST_BOOTSTRAP_TOKEN: &str = "bootstrap_dpop_test_secret_0123456789";

struct DpopTestServer {
    addr: SocketAddr,
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    dpop_nonces: Arc<InMemoryDpopNonceStore>,
    _handle: tokio::task::JoinHandle<()>,
}

impl DpopTestServer {
    async fn spawn(require_device_pop: bool, max_dpop_nonces: usize) -> Self {
        let mut config = ServerConfig::from_lookup(|key| match key {
            "VEIL_TOTP_ENCRYPTION_KEY" => Some("44".repeat(32)),
            "VEIL_CAPABILITY_SIGNING_KEY" => Some("77".repeat(32)),
            "VEIL_ADMIN_BOOTSTRAP_TOKEN" => Some(TEST_BOOTSTRAP_TOKEN.to_owned()),
            "VEIL_REQUIRE_DEVICE_POP" => {
                Some(if require_device_pop { "true" } else { "false" }.to_owned())
            }
            _ => None,
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.auth_rate_limit_max_requests = 500;

        let clock = Arc::new(TestClock::new(
            Utc.with_ymd_and_hms(2026, 6, 15, 12, 0, 0).unwrap(),
        ));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());
        let exchange_sessions = Arc::new(ExchangeSessionManager::new());
        let dpop_nonces = Arc::new(InMemoryDpopNonceStore::with_max_entries(max_dpop_nonces));

        let state = AppState::with_all_stores_and_dpop(
            Arc::new(config),
            identity_store,
            policy_store,
            key_vault,
            audit_store,
            exchange_sessions,
            Arc::clone(&dpop_nonces) as Arc<dyn DpopNonceStore>,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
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
            addr,
            base_url: format!("http://{addr}"),
            client: Client::new(),
            clock,
            dpop_nonces,
            _handle: handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn bootstrap_admin(&self, username: &str, password: &str) -> TestUser {
        let resp = self
            .client
            .post(self.url("/v1/admin/bootstrap"))
            .header("x-veil-bootstrap-token", TEST_BOOTSTRAP_TOKEN)
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        self.login_and_enroll_totp(username, password).await
    }

    async fn register_user(&self, username: &str, password: &str) -> TestUser {
        let resp = self
            .client
            .post(self.url("/v1/auth/register"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        self.login_and_enroll_totp(username, password).await
    }

    async fn login_only(&self, username: &str, password: &str) -> TestSession {
        let resp = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        TestSession {
            user_id: body["user_id"].as_str().unwrap().to_owned(),
            session_id: Uuid::parse_str(body["session_id"].as_str().unwrap()).unwrap(),
            access_token: body["access_token"].as_str().unwrap().to_owned(),
            refresh_token: body["refresh_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn login_and_enroll_totp(&self, username: &str, password: &str) -> TestUser {
        let session = self.login_only(username, password).await;
        let enroll_resp = self
            .client
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&session.access_token)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(enroll_resp.status(), StatusCode::OK);
        let enroll_body: Value = enroll_resp.json().await.unwrap();
        let totp_secret_b32 = enroll_body["secret_base32"].as_str().unwrap().to_owned();

        let code = generate_totp_code(&totp_secret_b32, self.clock.now());
        let confirm_resp = self
            .client
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&session.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm_resp.status(), StatusCode::OK);
        let confirm_body: Value = confirm_resp.json().await.unwrap();
        let step_up_token = confirm_body["step_up_token"].as_str().unwrap().to_owned();

        TestUser {
            username: username.to_owned(),
            password: password.to_owned(),
            user_id: session.user_id,
            session_id: session.session_id,
            access_token: session.access_token,
            refresh_token: session.refresh_token,
            totp_secret_b32,
            step_up_token,
        }
    }

    async fn fresh_step_up(&self, access_token: &str, totp_secret_b32: &str) -> String {
        self.clock.advance_secs(35);
        let code = generate_totp_code(totp_secret_b32, self.clock.now());
        let resp = self
            .client
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        body["step_up_token"].as_str().unwrap().to_owned()
    }

    async fn enroll_v3_device(
        &self,
        user_id: &str,
        access_token: &str,
        step_up_token: &str,
        device_id: &str,
        nonce: [u8; DPOP_NONCE_LEN],
    ) -> V3Device {
        let kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dpk = dsk.verifying_key().unwrap();
        let ts = self.clock.now().timestamp();
        let payload = build_v3_enroll_json(
            user_id,
            device_id,
            kp.public_key().as_bytes(),
            dpk.as_bytes(),
            &dsk,
            access_token,
            step_up_token,
            ts,
            nonce,
        );
        let resp = self
            .client
            .post(self.url("/v1/devices/enroll"))
            .bearer_auth(access_token)
            .header(STEP_UP_HEADER, step_up_token)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "v3 enroll failed: {}",
            resp.text().await.unwrap()
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(
            body["public_key_ed25519_b64"].as_str().unwrap(),
            BASE64_STANDARD.encode(dpk.as_bytes())
        );
        V3Device {
            device_id: device_id.to_owned(),
            kem_kp: kp,
            dsk,
        }
    }

    async fn enroll_legacy_device(
        &self,
        access_token: &str,
        step_up_token: &str,
        device_id: &str,
    ) -> ClientKeyPair {
        let kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let resp = self
            .client
            .post(self.url("/v1/devices/enroll"))
            .bearer_auth(access_token)
            .header(STEP_UP_HEADER, step_up_token)
            .json(&json!({
                "device_id": device_id,
                "public_key_b64": BASE64_STANDARD.encode(kp.public_key().as_bytes()),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        kp
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_dpop_request(
        &self,
        method: Method,
        path_and_query: &str,
        access_token: Option<&str>,
        step_up_token: Option<&str>,
        device: &V3Device,
        ts_unix_secs: i64,
        nonce: [u8; DPOP_NONCE_LEN],
        body_bytes: Vec<u8>,
    ) -> reqwest::Response {
        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let canonical = canonicalize_dpop_path_and_query(path, query).unwrap();
        let dpop_header = sign_dpop_header(
            method.as_str(),
            &canonical,
            &device.device_id,
            &device.dsk,
            ts_unix_secs,
            nonce,
            access_token.unwrap_or("").as_bytes(),
            step_up_token.unwrap_or("").as_bytes(),
            &body_bytes,
        );
        let mut req = self
            .client
            .request(method, self.url(path_and_query))
            .header(DEVICE_ID_HEADER, &device.device_id)
            .header(DPOP_HEADER, dpop_header);
        if let Some(tok) = access_token {
            req = req.bearer_auth(tok);
        }
        if let Some(su) = step_up_token {
            req = req.header(STEP_UP_HEADER, su);
        }
        if !body_bytes.is_empty() {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body_bytes);
        }
        req.send().await.unwrap()
    }
}

#[allow(dead_code)]
struct TestSession {
    user_id: String,
    session_id: Uuid,
    access_token: String,
    refresh_token: String,
}

#[allow(dead_code)]
struct TestUser {
    username: String,
    password: String,
    user_id: String,
    session_id: Uuid,
    access_token: String,
    refresh_token: String,
    totp_secret_b32: String,
    step_up_token: String,
}

struct V3Device {
    device_id: String,
    kem_kp: ClientKeyPair,
    dsk: Ed25519SigningKey,
}

fn generate_totp_code(secret_base32: &str, now: DateTime<Utc>) -> String {
    let secret = Secret::Encoded(secret_base32.to_owned())
        .to_bytes()
        .unwrap();
    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, secret, None, "test".to_owned()).unwrap();
    let unix = u64::try_from(now.timestamp()).unwrap();
    totp.generate(unix)
}

#[allow(clippy::too_many_arguments)]
fn build_v3_enroll_json(
    user_id: &str,
    device_id: &str,
    pk_x25519: &[u8; 32],
    pk_ed25519: &[u8; 32],
    dsk: &Ed25519SigningKey,
    access_token: &str,
    step_up_token: &str,
    ts_unix_secs: i64,
    nonce: [u8; DPOP_NONCE_LEN],
) -> Value {
    let access_sha = sha256_digest(access_token.as_bytes());
    let step_up_sha = sha256_digest(step_up_token.as_bytes());
    let transcript = build_device_self_pop_transcript(
        user_id,
        device_id,
        DEVICE_SELF_POP_KEM_ALG_X25519,
        pk_x25519,
        &[],
        pk_ed25519,
        &access_sha,
        &step_up_sha,
        ts_unix_secs,
        &nonce,
    );
    let sig = dsk.sign(&transcript).unwrap();
    json!({
        "device_id": device_id,
        "public_key_b64": BASE64_STANDARD.encode(pk_x25519),
        "public_key_ed25519_b64": BASE64_STANDARD.encode(pk_ed25519),
        "device_self_pop_ts_unix_secs": ts_unix_secs,
        "device_self_pop_nonce_b64": BASE64_STANDARD.encode(nonce),
        "device_self_pop_sig_b64": BASE64_STANDARD.encode(sig.as_bytes()),
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_dpop_header(
    method: &str,
    canonical_path_and_query: &str,
    device_id: &str,
    dsk: &Ed25519SigningKey,
    ts_unix_secs: i64,
    nonce: [u8; DPOP_NONCE_LEN],
    access_token_bytes: &[u8],
    step_up_bytes: &[u8],
    body_bytes: &[u8],
) -> String {
    let ts_ascii = ts_unix_secs.to_string();
    let nonce_b64url = encode_b64url_nopad(&nonce);
    let transcript = build_http_dpop_transcript(
        method,
        canonical_path_and_query,
        device_id,
        &ts_ascii,
        &nonce_b64url,
        access_token_bytes,
        step_up_bytes,
        body_bytes,
    );
    let sig = dsk.sign(&transcript).unwrap();
    format_dpop_proof_header(ts_unix_secs, &nonce, &sig).unwrap()
}

async fn send_raw_http1(addr: SocketAddr, raw_request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("invalid raw HTTP/1.1 response: {text:?}"));
    (status, text)
}

#[tokio::test]
async fn dpop_stolen_bearer_and_totp_without_dsk_rejected_under_strict_mode_and_all_three_phase2_ratchet_triggers()
 {
    // Part A: Strict mode (`VEIL_REQUIRE_DEVICE_POP=true`).
    let strict_srv = DpopTestServer::spawn(true, 1024).await;
    let admin_strict = strict_srv
        .bootstrap_admin("strict_admin@veil.test", "StrongPass!Strict1")
        .await;

    // Legacy enroll without Ed25519 self-PoP rejected under strict mode -> 401 DPOP_PROOF_MISSING.
    let legacy_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let legacy_enroll = strict_srv
        .client
        .post(strict_srv.url("/v1/devices/enroll"))
        .bearer_auth(&admin_strict.access_token)
        .header(STEP_UP_HEADER, &admin_strict.step_up_token)
        .json(&json!({
            "device_id": "dev_strict_legacy",
            "public_key_b64": BASE64_STANDARD.encode(legacy_kp.public_key().as_bytes()),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_enroll.status(), StatusCode::UNAUTHORIZED);
    let body: Value = legacy_enroll.json().await.unwrap();
    assert_eq!(body["error"]["code"], "DPOP_PROOF_MISSING");

    // Stolen Bearer + TOTP without X-Veil-DPoP on sensitive route -> 401 DPOP_PROOF_MISSING.
    let no_dpop = strict_srv
        .client
        .get(strict_srv.url("/v1/admin/audit-log"))
        .bearer_auth(&admin_strict.access_token)
        .header(STEP_UP_HEADER, &admin_strict.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(no_dpop.status(), StatusCode::UNAUTHORIZED);
    let body: Value = no_dpop.json().await.unwrap();
    assert_eq!(body["error"]["code"], "DPOP_PROOF_MISSING");

    // Part B: Phase 2 rolling mode (`VEIL_REQUIRE_DEVICE_POP=false`) — all 3 ratchet triggers + legacy compat.
    let srv = DpopTestServer::spawn(false, 1024).await;
    let admin = srv
        .bootstrap_admin("ratchet_admin@veil.test", "StrongPass!Ratchet1")
        .await;
    let alice = srv
        .register_user("ratchet_alice@veil.test", "StrongPass!Ratchet2")
        .await;

    // Assign Alice as workspace owner via admin (admin has no v3 devices yet -> legacy compat).
    let ws = "ws_ratchet_01";
    let assign_resp = srv
        .client
        .post(srv.url(&format!("/v1/policies/{ws}/roles")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({ "user_id": alice.user_id, "role": "owner" }))
        .send()
        .await
        .unwrap();
    assert_eq!(assign_resp.status(), StatusCode::CREATED);

    // Alice enrolls a legacy v2 device (no public_key_ed25519).
    let _legacy_dev = srv
        .enroll_legacy_device(&alice.access_token, &alice.step_up_token, "dev_alice_v2")
        .await;

    // Legacy unbound session on account with legacy v2 device succeeds without DPoP when flag=false.
    let legacy_roles = srv
        .client
        .get(srv.url(&format!("/v1/policies/{ws}/roles")))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_roles.status(), StatusCode::OK);

    // Alice enrolls a v3 device from her current session -> binds `alice.session_id` to `dev_alice_v3`!
    let dev_v3 = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_alice_v3",
            [1u8; 16],
        )
        .await;

    // Trigger (1): Bound session (`sessions.device_id IS NOT NULL`) omitting DPoP -> 401 DPOP_PROOF_MISSING!
    let trigger1 = srv
        .client
        .get(srv.url(&format!("/v1/policies/{ws}/roles")))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(trigger1.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        trigger1.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // Trigger (2): Fresh UNBOUND session (while Alice still has legacy `dev_alice_v2` active)
    // referencing v3 device `dev_alice_v3` in query OR body without DPoP -> 401 DPOP_PROOF_MISSING!
    let unbound_sess = srv.login_only(&alice.username, &alice.password).await;
    let unbound_su = srv
        .fresh_step_up(&unbound_sess.access_token, &alice.totp_secret_b32)
        .await;
    let trigger2_query = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?device_id=dev_alice_v3",
            alice.user_id
        )))
        .bearer_auth(&unbound_sess.access_token)
        .header(STEP_UP_HEADER, &unbound_su)
        .send()
        .await
        .unwrap();
    assert_eq!(trigger2_query.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        trigger2_query.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // Even percent-encoded `dev%5Falice%5Fv3` in query MUST NOT bypass Trigger (2)!
    let trigger2_encoded = srv
        .client
        .get(srv.url(&format!(
            "/v1/users/{}/devices/public-keys?device_id=dev%5Falice%5Fv3",
            alice.user_id
        )))
        .bearer_auth(&unbound_sess.access_token)
        .header(STEP_UP_HEADER, &unbound_su)
        .send()
        .await
        .unwrap();
    assert_eq!(trigger2_encoded.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        trigger2_encoded.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // Meanwhile, unbound session calling `/roles` (no device_id) while legacy `dev_alice_v2` is still active succeeds.
    let mixed_ok = srv
        .client
        .get(srv.url(&format!("/v1/policies/{ws}/roles")))
        .bearer_auth(&unbound_sess.access_token)
        .header(STEP_UP_HEADER, &unbound_su)
        .send()
        .await
        .unwrap();
    assert_eq!(mixed_ok.status(), StatusCode::OK);

    // Revoke legacy `dev_alice_v2` so ALL active devices (`dev_alice_v3`) have `public_key_ed25519 IS NOT NULL`.
    let revoke_v2 = srv
        .send_dpop_request(
            Method::POST,
            "/v1/devices/dev_alice_v2/revoke",
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev_v3,
            srv.clock.now().timestamp(),
            [2u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(revoke_v2.status(), StatusCode::OK);

    // Trigger (3): Unbound session calling `/roles` (no device_id in request) when ALL >= 1 active
    // devices on account have `public_key_ed25519 IS NOT NULL` -> 401 DPOP_PROOF_MISSING!
    let trigger3 = srv
        .client
        .get(srv.url(&format!("/v1/policies/{ws}/roles")))
        .bearer_auth(&unbound_sess.access_token)
        .header(STEP_UP_HEADER, &unbound_su)
        .send()
        .await
        .unwrap();
    assert_eq!(trigger3.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        trigger3.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // Valid DPoP with `dev_alice_v3` succeeds cleanly!
    let valid = srv
        .send_dpop_request(
            Method::GET,
            &format!("/v1/policies/{ws}/roles"),
            Some(&unbound_sess.access_token),
            Some(&unbound_su),
            &dev_v3,
            srv.clock.now().timestamp(),
            [3u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(valid.status(), StatusCode::OK);
}

#[tokio::test]
async fn dpop_device_id_mismatch_and_session_device_binding_mismatch_rejected() {
    let srv = DpopTestServer::spawn(true, 1024).await;
    let admin = srv
        .bootstrap_admin("mismatch_admin@veil.test", "StrongPass!Mismatch1")
        .await;
    let alice = srv
        .register_user("mismatch_alice@veil.test", "StrongPass!Mismatch2")
        .await;

    let admin_dev = srv
        .enroll_v3_device(
            &admin.user_id,
            &admin.access_token,
            &admin.step_up_token,
            "dev_admin_mm",
            [10u8; 16],
        )
        .await;
    let dev_a = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_alice_unmanaged",
            [11u8; 16],
        )
        .await;
    // Per ADR-005 §3.1.5, enrolling a second device requires a fresh unbound session.
    let alice_dev_b_sess = srv.login_only(&alice.username, &alice.password).await;
    let alice_dev_b_su = srv
        .fresh_step_up(&alice_dev_b_sess.access_token, &alice.totp_secret_b32)
        .await;
    let dev_b = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice_dev_b_sess.access_token,
            &alice_dev_b_su,
            "dev_alice_managed",
            [12u8; 16],
        )
        .await;

    // Elevate dev_b to Managed via admin with valid DPoP.
    let elevate_body = serde_json::to_vec(&json!({ "trust_posture": "managed" })).unwrap();
    let elevate = srv
        .send_dpop_request(
            Method::PUT,
            "/v1/admin/devices/dev_alice_managed/posture",
            Some(&admin.access_token),
            Some(&admin.step_up_token),
            &admin_dev,
            srv.clock.now().timestamp(),
            [13u8; 16],
            elevate_body,
        )
        .await;
    assert_eq!(elevate.status(), StatusCode::OK);

    // 1. Valid DPoP signed by unmanaged `dev_alice_unmanaged` claiming managed `dev_alice_managed`
    // in query param -> 403 DPOP_DEVICE_MISMATCH.
    let mismatch = srv
        .send_dpop_request(
            Method::GET,
            &format!(
                "/v1/users/{}/devices/public-keys?device_id=dev_alice_managed",
                alice.user_id
            ),
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev_a,
            srv.clock.now().timestamp(),
            [14u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(mismatch.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        mismatch.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_DEVICE_MISMATCH"
    );

    // 2. Alice's session is already bound to `dev_alice_unmanaged` (from first enroll);
    // presenting valid DPoP signed by `dev_alice_managed` on that same session -> 403 DPOP_SESSION_DEVICE_MISMATCH!
    let sess_mismatch = srv
        .send_dpop_request(
            Method::GET,
            &format!(
                "/v1/users/{}/devices/public-keys?device_id=dev_alice_managed",
                alice.user_id
            ),
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev_b,
            srv.clock.now().timestamp(),
            [15u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(sess_mismatch.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        sess_mismatch.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_SESSION_DEVICE_MISMATCH"
    );
}

#[tokio::test]
async fn abac_managed_only_policy_enforced_at_all_three_workspace_role_sites() {
    let srv = DpopTestServer::spawn(true, 1024).await;
    let admin = srv
        .bootstrap_admin("abac_admin@veil.test", "StrongPass!Abac1")
        .await;
    let owner = srv
        .register_user("abac_owner@veil.test", "StrongPass!Abac2")
        .await;
    let bob = srv
        .register_user("abac_bob@veil.test", "StrongPass!Abac3")
        .await;
    let carol = srv
        .register_user("abac_carol@veil.test", "StrongPass!Abac4")
        .await;

    let admin_dev = srv
        .enroll_v3_device(
            &admin.user_id,
            &admin.access_token,
            &admin.step_up_token,
            "dev_abac_admin",
            [20u8; 16],
        )
        .await;
    let owner_unmanaged = srv
        .enroll_v3_device(
            &owner.user_id,
            &owner.access_token,
            &owner.step_up_token,
            "dev_owner_unmanaged",
            [21u8; 16],
        )
        .await;

    // Separate session for owner's managed device so each session is bound to its respective device.
    let owner_managed_sess = srv.login_only(&owner.username, &owner.password).await;
    let owner_managed_su = srv
        .fresh_step_up(&owner_managed_sess.access_token, &owner.totp_secret_b32)
        .await;
    let owner_managed = srv
        .enroll_v3_device(
            &owner.user_id,
            &owner_managed_sess.access_token,
            &owner_managed_su,
            "dev_owner_managed",
            [22u8; 16],
        )
        .await;
    let bob_dev = srv
        .enroll_v3_device(
            &bob.user_id,
            &bob.access_token,
            &bob.step_up_token,
            "dev_abac_bob",
            [23u8; 16],
        )
        .await;

    // Elevate `dev_owner_managed` to `managed`.
    let resp = srv
        .send_dpop_request(
            Method::PUT,
            "/v1/admin/devices/dev_owner_managed/posture",
            Some(&admin.access_token),
            Some(&admin.step_up_token),
            &admin_dev,
            srv.clock.now().timestamp(),
            [24u8; 16],
            serde_json::to_vec(&json!({ "trust_posture": "managed" })).unwrap(),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Create workspace 1 for Site 1 (`WorkspaceManage`) and Site 2 (workspace-level `KeyRevoke`).
    let ws1 = "ws_abac_site12";
    for (uid, role, n) in [
        (&owner.user_id, "owner", 25u8),
        (&bob.user_id, "editor", 26u8),
    ] {
        let r = srv
            .send_dpop_request(
                Method::POST,
                &format!("/v1/policies/{ws1}/roles"),
                Some(&admin.access_token),
                Some(&admin.step_up_token),
                &admin_dev,
                srv.clock.now().timestamp(),
                [n; 16],
                serde_json::to_vec(&json!({ "user_id": uid, "role": role })).unwrap(),
            )
            .await;
        assert_eq!(r.status(), StatusCode::CREATED);
    }

    // Add ABAC rule denying non-Managed devices on `WorkspaceManage` (Site 1: http.rs:2612)
    // and on `KeyRevoke` (Site 2: http.rs:2922).
    // Note: ABAC rule uses `device_posture` / `min_device_posture` (explicit Deny when untrusted/trusted,
    // Add ABAC rule denying non-Managed devices on `WorkspaceManage` (Site 1: http.rs:2612)
    // using `Not(MinDevicePosture { min_posture: Managed })` so both None and Untrusted/Trusted fail closed!
    let deny_ws_manage_rule = json!({
        "effect": AbacEffect::Deny,
        "priority": 1,
        "condition": AbacCondition::All {
            conditions: vec![
                AbacCondition::ActionIn {
                    actions: vec![PolicyAction::WorkspaceManage],
                },
                AbacCondition::Not {
                    condition: Box::new(AbacCondition::MinDevicePosture {
                        min_posture: DeviceTrustPosture::Managed,
                    }),
                },
            ],
        },
    });
    let r = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws1}/rules"),
            Some(&admin.access_token),
            Some(&admin.step_up_token),
            &admin_dev,
            srv.clock.now().timestamp(),
            [27u8; 16],
            serde_json::to_vec(&deny_ws_manage_rule).unwrap(),
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // SITE 1 (`authorize_workspace_role_manager`): Unmanaged owner device calling list/assign -> 403!
    let list_unmanaged = srv
        .send_dpop_request(
            Method::GET,
            &format!("/v1/policies/{ws1}/roles"),
            Some(&owner.access_token),
            Some(&owner.step_up_token),
            &owner_unmanaged,
            srv.clock.now().timestamp(),
            [28u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(list_unmanaged.status(), StatusCode::FORBIDDEN);

    let assign_unmanaged = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws1}/roles"),
            Some(&owner.access_token),
            Some(&owner.step_up_token),
            &owner_unmanaged,
            srv.clock.now().timestamp(),
            [29u8; 16],
            serde_json::to_vec(&json!({ "user_id": carol.user_id, "role": "viewer" })).unwrap(),
        )
        .await;
    assert_eq!(assign_unmanaged.status(), StatusCode::FORBIDDEN);

    // Managed owner device succeeds on both list & assign!
    let list_managed = srv
        .send_dpop_request(
            Method::GET,
            &format!("/v1/policies/{ws1}/roles"),
            Some(&owner_managed_sess.access_token),
            Some(&owner_managed_su),
            &owner_managed,
            srv.clock.now().timestamp(),
            [30u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(list_managed.status(), StatusCode::OK);

    let assign_managed = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws1}/roles"),
            Some(&owner_managed_sess.access_token),
            Some(&owner_managed_su),
            &owner_managed,
            srv.clock.now().timestamp(),
            [31u8; 16],
            serde_json::to_vec(&json!({ "user_id": carol.user_id, "role": "viewer" })).unwrap(),
        )
        .await;
    assert_eq!(assign_managed.status(), StatusCode::CREATED);

    // SITE 2 (`execute_role_revocation` workspace-scoped KeyRevoke):
    // Workspace 2 allows `WorkspaceManage` from Trusted devices, but DENIES `KeyRevoke` unless Managed.
    let ws2 = "ws_abac_site2";
    for (uid, role, n) in [
        (&owner.user_id, "owner", 32u8),
        (&bob.user_id, "editor", 33u8),
    ] {
        let r = srv
            .send_dpop_request(
                Method::POST,
                &format!("/v1/policies/{ws2}/roles"),
                Some(&admin.access_token),
                Some(&admin.step_up_token),
                &admin_dev,
                srv.clock.now().timestamp(),
                [n; 16],
                serde_json::to_vec(&json!({ "user_id": uid, "role": role })).unwrap(),
            )
            .await;
        assert_eq!(r.status(), StatusCode::CREATED);
    }
    let deny_key_revoke_rule = json!({
        "effect": AbacEffect::Deny,
        "priority": 1,
        "condition": AbacCondition::All {
            conditions: vec![
                AbacCondition::ActionIn {
                    actions: vec![PolicyAction::KeyRevoke],
                },
                AbacCondition::Not {
                    condition: Box::new(AbacCondition::MinDevicePosture {
                        min_posture: DeviceTrustPosture::Managed,
                    }),
                },
            ],
        },
    });
    let r = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws2}/rules"),
            Some(&admin.access_token),
            Some(&admin.step_up_token),
            &admin_dev,
            srv.clock.now().timestamp(),
            [34u8; 16],
            serde_json::to_vec(&deny_key_revoke_rule).unwrap(),
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Unmanaged owner device passes `WorkspaceManage`, then FAILS Site 2 (`KeyRevoke`) -> 403!
    let revoke_site2_unmanaged = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws2}/roles/revoke"),
            Some(&owner.access_token),
            Some(&owner.step_up_token),
            &owner_unmanaged,
            srv.clock.now().timestamp(),
            [35u8; 16],
            serde_json::to_vec(&json!({ "user_id": bob.user_id, "workspace_only": true })).unwrap(),
        )
        .await;
    assert_eq!(revoke_site2_unmanaged.status(), StatusCode::FORBIDDEN);

    // Managed owner device succeeds on Site 2!
    let revoke_site2_managed = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws2}/roles/revoke"),
            Some(&owner_managed_sess.access_token),
            Some(&owner_managed_su),
            &owner_managed,
            srv.clock.now().timestamp(),
            [36u8; 16],
            serde_json::to_vec(&json!({ "user_id": bob.user_id, "workspace_only": true })).unwrap(),
        )
        .await;
    assert_eq!(revoke_site2_managed.status(), StatusCode::OK);

    // SITE 3 (`execute_role_revocation` per-affected-resource cascade loop):
    // Workspace 3 allows `WorkspaceManage` and untagged workspace `KeyRevoke` on Trusted devices,
    // but DENIES `KeyRevoke` on resources tagged `tier:restricted` unless device is Managed!
    let ws3 = "ws_abac_site3";
    for (uid, role, n) in [
        (&owner.user_id, "owner", 37u8),
        (&bob.user_id, "editor", 38u8),
    ] {
        let r = srv
            .send_dpop_request(
                Method::POST,
                &format!("/v1/policies/{ws3}/roles"),
                Some(&admin.access_token),
                Some(&admin.step_up_token),
                &admin_dev,
                srv.clock.now().timestamp(),
                [n; 16],
                serde_json::to_vec(&json!({ "user_id": uid, "role": role })).unwrap(),
            )
            .await;
        assert_eq!(r.status(), StatusCode::CREATED);
    }

    // Create a `tier:restricted` resource with an active envelope for Bob.
    let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    let aad = format!("{ws3}:res_secret_doc:{}:v1", bob_dev.device_id);
    let wrapped = wrap_key_with_options(
        &dek,
        bob_dev.kem_kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::File,
            key_version: 1,
            aad: aad.as_bytes(),
            lock_policy: Some(MemoryLockPolicy::NoLock),
        },
    )
    .unwrap();
    let (wrapped_ct, wrapped_tag) = wrapped
        .wrapped_key_ciphertext
        .split_at(wrapped.wrapped_key_ciphertext.len() - 16);
    let create_res_body = json!({
        "device_id": owner_managed.device_id,
        "current_blob_id": "a".repeat(64),
        "key_version": 1,
        "classification_tags": ["tier:restricted"],
        "envelopes": [{
            "recipient_user_id": bob.user_id,
            "recipient_device_id": bob_dev.device_id,
            "key_version": 1,
            "wrap_algorithm": KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm.as_str(),
            "payload_cipher_suite": CipherSuite::Aes256Gcm.as_str(),
            "ephemeral_public_key_b64": BASE64_STANDARD.encode(wrapped.ephemeral_public_key),
            "nonce_b64": BASE64_STANDARD.encode(wrapped.nonce),
            "wrapped_key_ciphertext_b64": BASE64_STANDARD.encode(wrapped_ct),
            "integrity_tag_b64": BASE64_STANDARD.encode(wrapped_tag),
            "aad_context_b64": BASE64_STANDARD.encode(aad.as_bytes()),
        }]
    });
    let r = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/workspaces/{ws3}/resources/res_secret_doc/envelopes"),
            Some(&owner_managed_sess.access_token),
            Some(&owner_managed_su),
            &owner_managed,
            srv.clock.now().timestamp(),
            [39u8; 16],
            serde_json::to_vec(&create_res_body).unwrap(),
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    let deny_restricted_revoke_rule = json!({
        "effect": AbacEffect::Deny,
        "priority": 1,
        "condition": AbacCondition::All {
            conditions: vec![
                AbacCondition::ActionIn {
                    actions: vec![PolicyAction::KeyRevoke],
                },
                AbacCondition::ResourceHasAnyTag {
                    tags: vec!["tier:restricted".to_owned()],
                },
                AbacCondition::Not {
                    condition: Box::new(AbacCondition::MinDevicePosture {
                        min_posture: DeviceTrustPosture::Managed,
                    }),
                },
            ],
        },
    });
    let r = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws3}/rules"),
            Some(&admin.access_token),
            Some(&admin.step_up_token),
            &admin_dev,
            srv.clock.now().timestamp(),
            [40u8; 16],
            serde_json::to_vec(&deny_restricted_revoke_rule).unwrap(),
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // Unmanaged owner device passes Site 1 (`WorkspaceManage`) and Site 2 (untagged workspace `KeyRevoke`),
    // then FAILS Site 3 (cascade per-affected-resource `KeyRevoke` on `tier:restricted` resource) -> 403!
    let cascade_unmanaged_post = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws3}/roles/revoke"),
            Some(&owner.access_token),
            Some(&owner.step_up_token),
            &owner_unmanaged,
            srv.clock.now().timestamp(),
            [41u8; 16],
            serde_json::to_vec(&json!({ "user_id": bob.user_id })).unwrap(),
        )
        .await;
    assert_eq!(cascade_unmanaged_post.status(), StatusCode::FORBIDDEN);

    let cascade_unmanaged_delete = srv
        .send_dpop_request(
            Method::DELETE,
            &format!("/v1/policies/{ws3}/roles/{}", bob.user_id),
            Some(&owner.access_token),
            Some(&owner.step_up_token),
            &owner_unmanaged,
            srv.clock.now().timestamp(),
            [42u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(cascade_unmanaged_delete.status(), StatusCode::FORBIDDEN);

    // Managed owner device succeeds on Site 3 and revokes Bob's role AND wrapped envelope!
    let cascade_managed = srv
        .send_dpop_request(
            Method::POST,
            &format!("/v1/policies/{ws3}/roles/revoke"),
            Some(&owner_managed_sess.access_token),
            Some(&owner_managed_su),
            &owner_managed,
            srv.clock.now().timestamp(),
            [43u8; 16],
            serde_json::to_vec(&json!({ "user_id": bob.user_id })).unwrap(),
        )
        .await;
    assert_eq!(cascade_managed.status(), StatusCode::OK);
    let body: Value = cascade_managed.json().await.unwrap();
    assert_eq!(body["revoked"], true);
    assert_eq!(body["revoked_envelopes"], 1);
}

#[tokio::test]
async fn duplicate_auth_and_dpop_headers_fail_closed_everywhere() {
    let srv = DpopTestServer::spawn(true, 1024).await;
    let alice = srv
        .register_user("dup_alice@veil.test", "StrongPass!Dup1")
        .await;
    let dev = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_dup_1",
            [50u8; 16],
        )
        .await;

    let path = format!(
        "/v1/users/{}/devices/public-keys?device_id=dev_dup_1",
        alice.user_id
    );
    let canonical = canonicalize_dpop_path_and_query(
        &format!("/v1/users/{}/devices/public-keys", alice.user_id),
        Some("device_id=dev_dup_1"),
    )
    .unwrap();

    // Test all 4 duplicate headers on a `require_device_pop` route -> 401 DPOP_PROOF_INVALID.
    for (idx, dup_target) in [
        AUTHORIZATION,
        HeaderName::from_static(STEP_UP_HEADER),
        HeaderName::from_static(SRV_DEV_HDR),
        HeaderName::from_static(SRV_DPOP_HDR),
    ]
    .into_iter()
    .enumerate()
    {
        let nonce = [51u8 + u8::try_from(idx).unwrap(); 16];
        let dpop = sign_dpop_header(
            "GET",
            &canonical,
            &dev.device_id,
            &dev.dsk,
            srv.clock.now().timestamp(),
            nonce,
            alice.access_token.as_bytes(),
            alice.step_up_token.as_bytes(),
            b"",
        );
        let mut headers = HeaderMap::new();
        headers.append(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", alice.access_token)).unwrap(),
        );
        headers.append(
            HeaderName::from_static(STEP_UP_HEADER),
            HeaderValue::from_str(&alice.step_up_token).unwrap(),
        );
        headers.append(
            HeaderName::from_static(SRV_DEV_HDR),
            HeaderValue::from_str(&dev.device_id).unwrap(),
        );
        headers.append(
            HeaderName::from_static(SRV_DPOP_HDR),
            HeaderValue::from_str(&dpop).unwrap(),
        );
        // Append the duplicate header!
        headers.append(
            dup_target.clone(),
            HeaderValue::from_static("duplicate_val"),
        );

        let resp = srv
            .client
            .get(srv.url(&path))
            .headers(headers)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "duplicate {dup_target} must return 401"
        );
        assert_eq!(
            resp.json::<Value>().await.unwrap()["error"]["code"],
            "DPOP_PROOF_INVALID",
            "duplicate {dup_target} must return DPOP_PROOF_INVALID"
        );
    }

    // Duplicate X-Veil-DPoP on POST /v1/devices/enroll -> 401 DPOP_PROOF_INVALID.
    let kp2 = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dsk2 = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let verifying_key2 = dsk2.verifying_key().unwrap();
    let enroll_payload = build_v3_enroll_json(
        &alice.user_id,
        "dev_dup_2",
        kp2.public_key().as_bytes(),
        verifying_key2.as_bytes(),
        &dsk2,
        &alice.access_token,
        &alice.step_up_token,
        srv.clock.now().timestamp(),
        [59u8; 16],
    );
    let mut enroll_headers = HeaderMap::new();
    enroll_headers.append(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", alice.access_token)).unwrap(),
    );
    enroll_headers.append(
        HeaderName::from_static(STEP_UP_HEADER),
        HeaderValue::from_str(&alice.step_up_token).unwrap(),
    );
    enroll_headers.append(
        HeaderName::from_static(SRV_DPOP_HDR),
        HeaderValue::from_static("v1.1.a.b"),
    );
    enroll_headers.append(
        HeaderName::from_static(SRV_DPOP_HDR),
        HeaderValue::from_static("v1.2.c.d"),
    );
    let dup_enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .headers(enroll_headers)
        .json(&enroll_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(dup_enroll.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        dup_enroll.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_INVALID"
    );

    // Duplicate X-Veil-Device-Id on POST /v1/auth/refresh -> 401 DPOP_PROOF_INVALID.
    let mut refresh_headers = HeaderMap::new();
    refresh_headers.append(
        HeaderName::from_static(SRV_DEV_HDR),
        HeaderValue::from_static("dev_dup_1"),
    );
    refresh_headers.append(
        HeaderName::from_static(SRV_DEV_HDR),
        HeaderValue::from_static("dev_dup_2"),
    );
    let dup_refresh = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .headers(refresh_headers)
        .json(&json!({ "refresh_token": alice.refresh_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_refresh.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        dup_refresh.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_INVALID"
    );
}

#[tokio::test]
async fn rfc3986_path_query_edge_cases_body_mutation_and_clock_skew() {
    let srv = DpopTestServer::spawn(true, 1024).await;
    let alice = srv
        .register_user("rfc_alice@veil.test", "StrongPass!Rfc3986")
        .await;
    let dev = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_rfc_1",
            [60u8; 16],
        )
        .await;

    let base_path = format!("/v1/users/{}/devices/public-keys", alice.user_id);

    // 1. Unsorted query params + literal `=` (%3D) + literal `+` (%2B) + key-only (`?foo`) verify cleanly!
    // Use raw query `?limit=10&device_id=dev_rfc_1` (unsorted: `limit` before `device_id`).
    let unsorted_resp = srv
        .send_dpop_request(
            Method::GET,
            &format!("{base_path}?limit=10&device_id=dev_rfc_1&offset=0"),
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev,
            srv.clock.now().timestamp(),
            [61u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(unsorted_resp.status(), StatusCode::OK);

    // Query with literal `=` (`k=a=b`), literal `+` (`p=a+b`), and key-only (`flag`):
    // Axum's serde Query ignores unknown query params on UserDeviceKeysQuery, so we can test
    // full end-to-end wire canonicalization parity over real HTTP!
    let tricky_query = "p=a+b&flag&k=a=b&device_id=dev_rfc_1";
    let tricky_canonical =
        canonicalize_dpop_path_and_query(&base_path, Some(tricky_query)).unwrap();
    assert_eq!(
        tricky_canonical,
        format!("{base_path}?device_id=dev_rfc_1&flag=&k=a%3Db&p=a%2Bb")
    );
    let tricky_dpop = sign_dpop_header(
        "GET",
        &tricky_canonical,
        &dev.device_id,
        &dev.dsk,
        srv.clock.now().timestamp(),
        [62u8; 16],
        alice.access_token.as_bytes(),
        alice.step_up_token.as_bytes(),
        b"",
    );
    let raw_tricky = format!(
        "GET {base_path}?{tricky_query} HTTP/1.1\r\n\
         Host: {}\r\n\
         Authorization: Bearer {}\r\n\
         X-Veil-Step-Up: {}\r\n\
         X-Veil-Device-Id: {}\r\n\
         X-Veil-DPoP: {tricky_dpop}\r\n\
         Connection: close\r\n\r\n",
        srv.addr, alice.access_token, alice.step_up_token, dev.device_id
    );
    let (status, raw_body) = send_raw_http1(srv.addr, &raw_tricky).await;
    assert_eq!(status, 200, "tricky RFC 3986 query failed: {raw_body}");

    // 2. Malformed `%ZZ`, non-UTF-8 `%FF`, dot segment `%2e%2e`, and empty `&` segments (`&&`, trailing `&`)
    // MUST fail closed with 401 DPOP_PROOF_INVALID!
    let dummy_dpop = format_dpop_proof_header(
        srv.clock.now().timestamp(),
        &[63u8; 16],
        &Ed25519Signature::from_bytes([0x11u8; 64]),
    )
    .unwrap();
    for bad_target in [
        format!("{base_path}?device_id=dev_rfc_1&bad=%ZZ"),
        format!("{base_path}?device_id=dev_rfc_1&bad=%FF"),
        format!("{base_path}?device_id=dev_rfc_1&&limit=1"),
        format!("{base_path}?device_id=dev_rfc_1&"),
        format!("{base_path}?&device_id=dev_rfc_1"),
        "/v1/users/%2e%2e/devices/public-keys?device_id=dev_rfc_1".to_owned(),
        "/v1/users/%FF/devices/public-keys?device_id=dev_rfc_1".to_owned(),
    ] {
        let raw_req = format!(
            "GET {bad_target} HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: Bearer {}\r\n\
             X-Veil-Step-Up: {}\r\n\
             X-Veil-Device-Id: {}\r\n\
             X-Veil-DPoP: {dummy_dpop}\r\n\
             Connection: close\r\n\r\n",
            srv.addr, alice.access_token, alice.step_up_token, dev.device_id
        );
        let (st, resp_txt) = send_raw_http1(srv.addr, &raw_req).await;
        assert_eq!(st, 401, "malformed target `{bad_target}` got: {resp_txt}");
        assert!(
            resp_txt.contains("DPOP_PROOF_INVALID"),
            "malformed target `{bad_target}` must return DPOP_PROOF_INVALID, got: {resp_txt}"
        );
    }

    // 3. Body byte mutation (flip 1 byte after signing) -> 401 DPOP_PROOF_INVALID!
    let orig_body = serde_json::to_vec(&json!({
        "workspace_id": "ws_mut_1",
        "resource_id": "res_mut_1",
        "device_id": "dev_rfc_1"
    }))
    .unwrap();
    let dpop_for_orig = sign_dpop_header(
        "POST",
        "/v1/keys/exchange/session",
        &dev.device_id,
        &dev.dsk,
        srv.clock.now().timestamp(),
        [64u8; 16],
        alice.access_token.as_bytes(),
        alice.step_up_token.as_bytes(),
        &orig_body,
    );
    let mut mutated_body = orig_body;
    // Flip a single byte in resource_id ("res_mut_1" -> "res_mut_2").
    let pos = mutated_body
        .windows(9)
        .position(|w| w == b"res_mut_1")
        .unwrap();
    mutated_body[pos + 8] = b'2';
    let mutated_resp = srv
        .client
        .post(srv.url("/v1/keys/exchange/session"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .header(DEVICE_ID_HEADER, &dev.device_id)
        .header(DPOP_HEADER, dpop_for_orig)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(mutated_body)
        .send()
        .await
        .unwrap();
    assert_eq!(mutated_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        mutated_resp.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_INVALID"
    );

    // 4. Clock skew boundary: +60s succeeds, +61s returns 401 DPOP_CLOCK_SKEW_EXCEEDED
    // with BOTH `error.server_time_utc` AND HTTP `Date` header!
    let now_ts = srv.clock.now().timestamp();
    let at_edge = srv
        .send_dpop_request(
            Method::GET,
            &format!("{base_path}?device_id=dev_rfc_1"),
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev,
            now_ts + 60,
            [65u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(at_edge.status(), StatusCode::OK);

    let skewed = srv
        .send_dpop_request(
            Method::GET,
            &format!("{base_path}?device_id=dev_rfc_1"),
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev,
            now_ts + 61,
            [66u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(skewed.status(), StatusCode::UNAUTHORIZED);
    assert!(
        skewed.headers().contains_key(reqwest::header::DATE),
        "401 DPOP_CLOCK_SKEW_EXCEEDED must include HTTP Date header"
    );
    let skewed_body: Value = skewed.json().await.unwrap();
    assert_eq!(skewed_body["error"]["code"], "DPOP_CLOCK_SKEW_EXCEEDED");
    assert!(
        skewed_body["error"]["server_time_utc"].is_string(),
        "401 DPOP_CLOCK_SKEW_EXCEEDED must include error.server_time_utc"
    );
}

#[tokio::test]
async fn verification_before_insertion_dos_and_replay_detection_on_dpop_and_enroll() {
    // Tiny nonce-store capacity (2) makes any forged-signature insertion immediately fatal!
    let srv = DpopTestServer::spawn(true, 2).await;
    let alice = srv
        .register_user("dos_alice@veil.test", "StrongPass!Dos1")
        .await;

    // 1. Send 5 forged `device_self_pop_sig_b64` enrollments (including nonce `n_enroll`).
    let kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dpk = dsk.verifying_key().unwrap();
    let n_enroll = [70u8; 16];
    let now_ts = srv.clock.now().timestamp();

    for attempt in 0..5u8 {
        let nonce = if attempt == 0 {
            n_enroll
        } else {
            [70u8 + attempt; 16]
        };
        let mut forged = build_v3_enroll_json(
            &alice.user_id,
            "dev_dos_1",
            kp.public_key().as_bytes(),
            dpk.as_bytes(),
            &dsk,
            &alice.access_token,
            &alice.step_up_token,
            now_ts,
            nonce,
        );
        // Tamper signature bytes so Ed25519 verify_strict fails.
        forged["device_self_pop_sig_b64"] = Value::String(BASE64_STANDARD.encode([0x55u8; 64]));
        let resp = srv
            .client
            .post(srv.url("/v1/devices/enroll"))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .json(&forged)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.json::<Value>().await.unwrap()["error"]["code"],
            "DPOP_PROOF_INVALID"
        );
    }
    // Forged enrollment signatures MUST NOT have consumed ANY nonce-store capacity!
    assert_eq!(srv.dpop_nonces.len(), 0);

    // Valid enrollment using the EXACT SAME nonce `n_enroll` succeeds cleanly!
    let valid_enroll = build_v3_enroll_json(
        &alice.user_id,
        "dev_dos_1",
        kp.public_key().as_bytes(),
        dpk.as_bytes(),
        &dsk,
        &alice.access_token,
        &alice.step_up_token,
        now_ts,
        n_enroll,
    );
    let ok_enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&valid_enroll)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_enroll.status(), StatusCode::OK);
    assert_eq!(srv.dpop_nonces.len(), 1);

    // Replaying that exact valid enrollment proof on Alice's now-bound session fails closed
    // with 403 DPOP_SESSION_DEVICE_MISMATCH (ADR-005 §3.1.5) and consumes zero extra nonces.
    let replay_enroll_bound = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&valid_enroll)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_enroll_bound.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        replay_enroll_bound.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_SESSION_DEVICE_MISMATCH"
    );
    assert_eq!(srv.dpop_nonces.len(), 1);

    // On a fresh unbound session, re-submitting already-registered `dev_dos_1` with a
    // valid self-PoP and fresh nonce fails with 409 DEVICE_ID_CONFLICT BEFORE touching
    // `DpopNonceStore` (zero nonce capacity consumed!).
    let alice_fresh = srv.login_only(&alice.username, &alice.password).await;
    let alice_fresh_su = srv
        .fresh_step_up(&alice_fresh.access_token, &alice.totp_secret_b32)
        .await;
    let dup_enroll = build_v3_enroll_json(
        &alice.user_id,
        "dev_dos_1",
        kp.public_key().as_bytes(),
        dpk.as_bytes(),
        &dsk,
        &alice_fresh.access_token,
        &alice_fresh_su,
        now_ts,
        [79u8; 16],
    );
    let dup_resp = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice_fresh.access_token)
        .header(STEP_UP_HEADER, &alice_fresh_su)
        .json(&dup_enroll)
        .send()
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        dup_resp.json::<Value>().await.unwrap()["error"]["code"],
        "DEVICE_ID_CONFLICT"
    );
    assert_eq!(
        srv.dpop_nonces.len(),
        1,
        "duplicate device_id pre-check must reject BEFORE consuming DpopNonceStore capacity"
    );

    let dev = V3Device {
        device_id: "dev_dos_1".to_owned(),
        kem_kp: kp,
        dsk,
    };
    let req_path = format!(
        "/v1/users/{}/devices/public-keys?device_id=dev_dos_1",
        alice.user_id
    );

    // 2. Send 5 forged `X-Veil-DPoP` requests to `require_device_pop` (including nonce `n_req`).
    let n_req = [80u8; 16];
    for attempt in 0..5u8 {
        let nonce = if attempt == 0 {
            n_req
        } else {
            [80u8 + attempt; 16]
        };
        let forged_dpop =
            format_dpop_proof_header(now_ts, &nonce, &Ed25519Signature::from_bytes([0x22u8; 64]))
                .unwrap();
        let resp = srv
            .client
            .get(srv.url(&req_path))
            .bearer_auth(&alice.access_token)
            .header(STEP_UP_HEADER, &alice.step_up_token)
            .header(DEVICE_ID_HEADER, &dev.device_id)
            .header(DPOP_HEADER, forged_dpop)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.json::<Value>().await.unwrap()["error"]["code"],
            "DPOP_PROOF_INVALID"
        );
    }
    // Nonce store still only has the 1 valid enrollment nonce!
    assert_eq!(srv.dpop_nonces.len(), 1);

    // 3. Valid `X-Veil-DPoP` request using the EXACT SAME nonce `n_req` succeeds!
    let ok_req = srv
        .send_dpop_request(
            Method::GET,
            &req_path,
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev,
            now_ts,
            n_req,
            Vec::new(),
        )
        .await;
    assert_eq!(ok_req.status(), StatusCode::OK);
    assert_eq!(srv.dpop_nonces.len(), 2);

    // 4. Replaying valid request with `n_req` returns 401 DPOP_REPLAY_DETECTED!
    let replay_req = srv
        .send_dpop_request(
            Method::GET,
            &req_path,
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev,
            now_ts,
            n_req,
            Vec::new(),
        )
        .await;
    assert_eq!(replay_req.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        replay_req.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_REPLAY_DETECTED"
    );

    // 5. Third fresh valid nonce while store is saturated (cap=2) fails closed 429 DPOP_NONCE_STORE_SATURATED!
    let saturated_req = srv
        .send_dpop_request(
            Method::GET,
            &req_path,
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev,
            now_ts,
            [89u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(saturated_req.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        saturated_req.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_NONCE_STORE_SATURATED"
    );
}

#[tokio::test]
async fn revoked_device_immediately_invalidates_bound_session_and_rejects_dpop() {
    let srv = DpopTestServer::spawn(true, 1024).await;
    let alice = srv
        .register_user("rev_alice@veil.test", "StrongPass!Revoke1")
        .await;
    let dev_a = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_rev_a",
            [90u8; 16],
        )
        .await;

    // Revoke `dev_rev_a` via `POST /v1/devices/dev_rev_a/revoke` using valid DPoP.
    let revoke_resp = srv
        .send_dpop_request(
            Method::POST,
            "/v1/devices/dev_rev_a/revoke",
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev_a,
            srv.clock.now().timestamp(),
            [91u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    // 1. Alice's session bound to `dev_rev_a` immediately fails with 401 SESSION_REVOKED!
    let bound_after_revoke = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bound_after_revoke.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        bound_after_revoke.json::<Value>().await.unwrap()["error"]["code"],
        "SESSION_REVOKED"
    );

    // 2. A fresh unbound session presenting `dev_rev_a`'s DPoP fails with 403 DPOP_DEVICE_REVOKED!
    let fresh_sess = srv.login_only(&alice.username, &alice.password).await;
    let fresh_su = srv
        .fresh_step_up(&fresh_sess.access_token, &alice.totp_secret_b32)
        .await;
    let revoked_dpop = srv
        .send_dpop_request(
            Method::GET,
            &format!(
                "/v1/users/{}/devices/public-keys?device_id=dev_rev_a",
                alice.user_id
            ),
            Some(&fresh_sess.access_token),
            Some(&fresh_su),
            &dev_a,
            srv.clock.now().timestamp(),
            [92u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(revoked_dpop.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        revoked_dpop.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_DEVICE_REVOKED"
    );
}

#[tokio::test]
async fn refresh_and_rotate_credentials_enforce_dpop_before_mutation() {
    let srv = DpopTestServer::spawn(false, 1024).await;
    let alice = srv
        .register_user("auth_mut_alice@veil.test", "StrongPass!Mut1")
        .await;
    let legacy_bob = srv
        .register_user("auth_mut_bob@veil.test", "StrongPass!Mut2")
        .await;

    // Legacy unbound Bob refreshes & rotates credentials without DPoP when flag=false.
    let bob_refresh = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": legacy_bob.refresh_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_refresh.status(), StatusCode::OK);

    // Enroll Alice's v3 device (binds `alice.session_id` to `dev_mut_a`).
    let dev_a = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_mut_a",
            [100u8; 16],
        )
        .await;

    // 1. Bound session calling `POST /v1/auth/refresh` WITHOUT DPoP -> 401 DPOP_PROOF_MISSING
    // AND does NOT rotate the refresh token!
    let refresh_body =
        serde_json::to_vec(&json!({ "refresh_token": alice.refresh_token })).unwrap();
    let missing_dpop_refresh = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(refresh_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(missing_dpop_refresh.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        missing_dpop_refresh.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // 2. Now send valid DPoP on `POST /v1/auth/refresh` with `raw_access_token = b""` + raw body SHA-256
    // using the EXACT SAME refresh token -> succeeds (`200 OK`) and preserves `sessions.device_id`!
    let ok_refresh = srv
        .send_dpop_request(
            Method::POST,
            "/v1/auth/refresh",
            None, // empty Bearer hash SHA-256(b"") per ADR-005 §3.3.1!
            None,
            &dev_a,
            srv.clock.now().timestamp(),
            [101u8; 16],
            refresh_body,
        )
        .await;
    assert_eq!(ok_refresh.status(), StatusCode::OK);
    let refreshed: Value = ok_refresh.json().await.unwrap();
    let new_access = refreshed["access_token"].as_str().unwrap().to_owned();
    let new_refresh = refreshed["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(new_access, alice.access_token);
    assert_ne!(new_refresh, alice.refresh_token);

    // Verify `sessions.device_id` was preserved after refresh (omitting DPoP on new refresh fails!).
    let still_bound_refresh = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": new_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(still_bound_refresh.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        still_bound_refresh.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // 3. `POST /v1/auth/rotate-credentials` on an UNBOUND session of Alice (who has >= 1 active v3 device)
    // WITHOUT DPoP -> 401 DPOP_PROOF_MISSING (even while `VEIL_REQUIRE_DEVICE_POP=false`!).
    let unbound = srv.login_only(&alice.username, &alice.password).await;
    let unbound_su = srv
        .fresh_step_up(&unbound.access_token, &alice.totp_secret_b32)
        .await;
    let rotate_body = serde_json::to_vec(&json!({
        "current_password": alice.password,
        "new_password": "StrongPass!MutRotated99"
    }))
    .unwrap();
    let missing_rotate = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&unbound.access_token)
        .header(STEP_UP_HEADER, &unbound_su)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(rotate_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(missing_rotate.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        missing_rotate.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // 4. `POST /v1/auth/rotate-credentials` WITH valid DPoP -> succeeds (`200 OK`)!
    let ok_rotate = srv
        .send_dpop_request(
            Method::POST,
            "/v1/auth/rotate-credentials",
            Some(&unbound.access_token),
            Some(&unbound_su),
            &dev_a,
            srv.clock.now().timestamp(),
            [102u8; 16],
            rotate_body,
        )
        .await;
    assert_eq!(ok_rotate.status(), StatusCode::OK);
}

#[tokio::test]
async fn phase2_ratchet_blocks_path_param_revoke_and_admin_posture_without_dpop() {
    let srv = DpopTestServer::spawn(false, 1024).await;
    let admin = srv
        .bootstrap_admin("path_ratchet_admin@veil.test", "StrongPass!PathAdm1")
        .await;
    let alice = srv
        .register_user("path_ratchet_alice@veil.test", "StrongPass!PathUsr1")
        .await;

    // Both admin and alice have mixed accounts: 1 active legacy v2 + 1 active v3 device.
    let _admin_v2 = srv
        .enroll_legacy_device(&admin.access_token, &admin.step_up_token, "dev_admin_p2_v2")
        .await;
    let _admin_v3 = srv
        .enroll_v3_device(
            &admin.user_id,
            &admin.access_token,
            &admin.step_up_token,
            "dev_admin_p2_v3",
            [110u8; 16],
        )
        .await;

    let _alice_v2 = srv
        .enroll_legacy_device(&alice.access_token, &alice.step_up_token, "dev_alice_p2_v2")
        .await;
    let _alice_v3 = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_alice_p2_v3",
            [111u8; 16],
        )
        .await;

    // Fresh UNBOUND sessions for both alice and admin (ZERO DPoP headers).
    let alice_unbound = srv.login_only(&alice.username, &alice.password).await;
    let alice_unbound_su = srv
        .fresh_step_up(&alice_unbound.access_token, &alice.totp_secret_b32)
        .await;
    let admin_unbound = srv.login_only(&admin.username, &admin.password).await;
    let admin_unbound_su = srv
        .fresh_step_up(&admin_unbound.access_token, &admin.totp_secret_b32)
        .await;

    // 1. POST /v1/devices/{v3}/revoke without DPoP (plain & percent-encoded) -> 401 DPOP_PROOF_MISSING.
    for revoke_path in [
        "/v1/devices/dev_alice_p2_v3/revoke",
        "/v1/devices/dev%5Falice%5Fp2%5Fv3/revoke",
    ] {
        let resp = srv
            .client
            .post(srv.url(revoke_path))
            .bearer_auth(&alice_unbound.access_token)
            .header(STEP_UP_HEADER, &alice_unbound_su)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "path `{revoke_path}` must fail closed with 401"
        );
        assert_eq!(
            resp.json::<Value>().await.unwrap()["error"]["code"],
            "DPOP_PROOF_MISSING"
        );
    }

    // 2. PUT /v1/admin/devices/{v3}/posture & /hardware-posture without DPoP -> 401 DPOP_PROOF_MISSING
    // (both for admin's own v3 device AND another user's v3 device).
    for target_dev in ["dev_admin_p2_v3", "dev_alice_p2_v3"] {
        let posture_resp = srv
            .client
            .put(srv.url(&format!("/v1/admin/devices/{target_dev}/posture")))
            .bearer_auth(&admin_unbound.access_token)
            .header(STEP_UP_HEADER, &admin_unbound_su)
            .json(&json!({ "trust_posture": "managed" }))
            .send()
            .await
            .unwrap();
        assert_eq!(posture_resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            posture_resp.json::<Value>().await.unwrap()["error"]["code"],
            "DPOP_PROOF_MISSING"
        );

        let hw_resp = srv
            .client
            .put(srv.url(&format!("/v1/admin/devices/{target_dev}/hardware-posture")))
            .bearer_auth(&admin_unbound.access_token)
            .header(STEP_UP_HEADER, &admin_unbound_su)
            .json(&json!({ "hardware_isolation_posture": "apple_secure_enclave" }))
            .send()
            .await
            .unwrap();
        assert_eq!(hw_resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            hw_resp.json::<Value>().await.unwrap()["error"]["code"],
            "DPOP_PROOF_MISSING"
        );
    }

    // Verify all v3 devices remain active with unchanged default postures.
    for (token, expected_dev) in [
        (&alice_unbound.access_token, "dev_alice_p2_v3"),
        (&admin_unbound.access_token, "dev_admin_p2_v3"),
    ] {
        let list_resp = srv
            .client
            .get(srv.url("/v1/devices"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_body: Value = list_resp.json().await.unwrap();
        let dev = list_body["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["device_id"] == expected_dev)
            .unwrap();
        assert_eq!(dev["status"], "active");
        assert_eq!(dev["trust_posture"], "trusted");
        assert_eq!(dev["hardware_isolation_posture"], "software_only");
    }
}

#[tokio::test]
async fn phase2_ratchet_blocks_legacy_enroll_downgrade_on_bound_session_and_all_v3_account() {
    let srv = DpopTestServer::spawn(false, 1024).await;
    let alice = srv
        .register_user("enroll_ratchet_alice@veil.test", "StrongPass!EnrRat1")
        .await;
    let bob = srv
        .register_user("enroll_ratchet_bob@veil.test", "StrongPass!EnrRat2")
        .await;

    // Alice enrolls a single v3 device -> 100%-v3 account, and `alice.session_id` is now bound.
    let _alice_v3 = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_alice_only_v3",
            [120u8; 16],
        )
        .await;

    let legacy_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let legacy_pk_b64 = BASE64_STANDARD.encode(legacy_kp.public_key().as_bytes());

    // 1. Bound session on 100%-v3 account trying to enroll legacy v2 device -> 403 DPOP_SESSION_DEVICE_MISMATCH.
    let bound_downgrade = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&json!({
            "device_id": "dev_downgrade_bound",
            "public_key_b64": legacy_pk_b64,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bound_downgrade.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bound_downgrade.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_SESSION_DEVICE_MISMATCH"
    );

    // 2. Fresh UNBOUND session on 100%-v3 account trying to enroll legacy v2 device -> 401 DPOP_PROOF_MISSING.
    let alice_unbound = srv.login_only(&alice.username, &alice.password).await;
    let alice_unbound_su = srv
        .fresh_step_up(&alice_unbound.access_token, &alice.totp_secret_b32)
        .await;
    let unbound_downgrade = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice_unbound.access_token)
        .header(STEP_UP_HEADER, &alice_unbound_su)
        .json(&json!({
            "device_id": "dev_downgrade_unbound",
            "public_key_b64": legacy_pk_b64,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unbound_downgrade.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unbound_downgrade.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // Verify NO legacy device was inserted on Alice's account.
    let alice_devices: Value = srv
        .client
        .get(srv.url("/v1/devices"))
        .bearer_auth(&alice_unbound.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_list = alice_devices["devices"].as_array().unwrap();
    assert_eq!(alice_list.len(), 1);
    assert_eq!(alice_list[0]["device_id"], "dev_alice_only_v3");

    // 3. Mixed v2+v3 account on a BOUND session must also refuse enrollment -> 403 DPOP_SESSION_DEVICE_MISMATCH.
    let _bob_v2 = srv
        .enroll_legacy_device(&bob.access_token, &bob.step_up_token, "dev_bob_v2")
        .await;
    let _bob_v3 = srv
        .enroll_v3_device(
            &bob.user_id,
            &bob.access_token,
            &bob.step_up_token,
            "dev_bob_v3",
            [121u8; 16],
        )
        .await;
    let bob_bound_legacy = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&bob.access_token)
        .header(STEP_UP_HEADER, &bob.step_up_token)
        .json(&json!({
            "device_id": "dev_bob_bound_legacy",
            "public_key_b64": legacy_pk_b64,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_bound_legacy.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bob_bound_legacy.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_SESSION_DEVICE_MISMATCH"
    );
}

#[tokio::test]
async fn phase2_ratchet_blocks_malformed_pct_query_on_revoked_v3_and_duplicate_device_id_queries() {
    let srv = DpopTestServer::spawn(false, 1024).await;
    let alice = srv
        .register_user("query_ratchet_alice@veil.test", "StrongPass!QryRat1")
        .await;

    // Mixed account: legacy v2 + active v3 + revoked v3.
    let _dev_v2 = srv
        .enroll_legacy_device(&alice.access_token, &alice.step_up_token, "dev_q_v2")
        .await;
    let dev_v3_active = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_q_v3_active",
            [130u8; 16],
        )
        .await;
    let alice_second_sess = srv.login_only(&alice.username, &alice.password).await;
    let alice_second_su = srv
        .fresh_step_up(&alice_second_sess.access_token, &alice.totp_secret_b32)
        .await;
    let _dev_v3_revoked = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice_second_sess.access_token,
            &alice_second_su,
            "dev_q_v3_rev",
            [131u8; 16],
        )
        .await;

    // Revoke `dev_q_v3_rev` using valid DPoP from `dev_q_v3_active`.
    let revoke_resp = srv
        .send_dpop_request(
            Method::POST,
            "/v1/devices/dev_q_v3_rev/revoke",
            Some(&alice.access_token),
            Some(&alice.step_up_token),
            &dev_v3_active,
            srv.clock.now().timestamp(),
            [132u8; 16],
            Vec::new(),
        )
        .await;
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let unbound = srv.login_only(&alice.username, &alice.password).await;
    let unbound_su = srv
        .fresh_step_up(&unbound.access_token, &alice.totp_secret_b32)
        .await;

    // 1. Percent-encoded query + trailing '&' targeting REVOKED v3 device `dev_q_v3_rev`
    // MUST return 401 DPOP_PROOF_MISSING (not 403 DEVICE_REVOKED)!
    // `dev_q_v3_rev` in lowercase %XX hex: %64%65%76%5f%71%5f%76%33%5f%72%65%76
    let raw_pct_req = format!(
        "GET /v1/keys/envelopes/res_1?workspace_id=ws_1&device_id=%64%65%76%5f%71%5f%76%33%5f%72%65%76& HTTP/1.1\r\n\
         Host: {}\r\n\
         Authorization: Bearer {}\r\n\
         X-Veil-Step-Up: {}\r\n\
         Connection: close\r\n\r\n",
        srv.addr, unbound.access_token, unbound_su
    );
    let (pct_status, pct_resp) = send_raw_http1(srv.addr, &raw_pct_req).await;
    assert_eq!(
        pct_status, 401,
        "malformed pct-encoded query targeting revoked v3 device must return 401, got: {pct_resp}"
    );
    assert!(
        pct_resp.contains("DPOP_PROOF_MISSING"),
        "expected DPOP_PROOF_MISSING (not DEVICE_REVOKED), got: {pct_resp}"
    );

    // 2. Duplicate `device_id` query params (`?device_id=dev_q_v2&device_id=dev_q_v3_active`
    // and `?device_id=dev_q_v2&device_id=dev_q_v3_rev`) MUST return 401 DPOP_PROOF_MISSING!
    for dup_query in [
        format!(
            "/v1/users/{}/devices/public-keys?device_id=dev_q_v2&device_id=dev_q_v3_active",
            alice.user_id
        ),
        format!(
            "/v1/users/{}/devices/public-keys?device_id=dev_q_v2&device_id=dev_q_v3_rev",
            alice.user_id
        ),
    ] {
        let dup_resp = srv
            .client
            .get(srv.url(&dup_query))
            .bearer_auth(&unbound.access_token)
            .header(STEP_UP_HEADER, &unbound_su)
            .send()
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            dup_resp.json::<Value>().await.unwrap()["error"]["code"],
            "DPOP_PROOF_MISSING"
        );
    }

    // 3. Oversized payloads on `/v1/auth/refresh` (> 4 KiB) and `/v1/auth/rotate-credentials`
    // (> 2 MiB) uniformly return JSON `413 PAYLOAD_TOO_LARGE`.
    let oversized_refresh = vec![b'a'; 4 * 1024 + 64];
    let refresh_413 = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(oversized_refresh)
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        refresh_413.json::<Value>().await.unwrap()["error"]["code"],
        "PAYLOAD_TOO_LARGE"
    );

    let oversized_rotate = vec![b'a'; 2 * 1024 * 1024 + 64];
    let rotate_413 = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&unbound.access_token)
        .header(STEP_UP_HEADER, &unbound_su)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(oversized_rotate)
        .send()
        .await
        .unwrap();
    assert_eq!(rotate_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        rotate_413.json::<Value>().await.unwrap()["error"]["code"],
        "PAYLOAD_TOO_LARGE"
    );
}

#[test]
fn openapi_3_1_spec_documents_dpop_security_schemes_and_schemas() {
    let raw_spec = include_str!("../../../docs/openapi/veil-server-v1.json");
    let spec: Value = serde_json::from_str(raw_spec).unwrap();
    assert!(spec["components"]["securitySchemes"]["deviceId"].is_object());
    assert!(spec["components"]["securitySchemes"]["deviceDpop"].is_object());
    assert!(
        spec["components"]["schemas"]["ErrorEnvelope"]["properties"]["error"]["properties"]["server_time_utc"]
            .is_object()
    );
    let enroll_props = &spec["components"]["schemas"]["DeviceEnrollRequest"]["properties"];
    for field in [
        "public_key_ed25519_b64",
        "device_self_pop_ts_unix_secs",
        "device_self_pop_nonce_b64",
        "device_self_pop_sig_b64",
    ] {
        assert!(
            enroll_props[field].is_object(),
            "DeviceEnrollRequest missing OpenAPI field `{field}`"
        );
    }
    assert!(
        spec["components"]["schemas"]["DeviceKeyResponse"]["properties"]["public_key_ed25519_b64"]
            .is_object()
    );
    assert!(
        spec["components"]["schemas"]["UserDevicePublicKeysResponse"]["properties"]["devices"]
            ["items"]["properties"]["public_key_ed25519_b64"]
            .is_object()
    );

    // Verify every `require_device_pop` route plus `/v1/auth/refresh` and
    // `/v1/auth/rotate-credentials` attaches both `deviceId` and `deviceDpop`.
    let expected_dpop_ops = [
        ("post", "/v1/auth/refresh"),
        ("post", "/v1/auth/rotate-credentials"),
        ("post", "/v1/admin/accounts"),
        ("get", "/v1/admin/accounts/{user_id}"),
        ("post", "/v1/admin/accounts/{user_id}/suspend"),
        ("post", "/v1/admin/accounts/{user_id}/revoke"),
        ("post", "/v1/admin/accounts/{user_id}/activate"),
        ("put", "/v1/admin/devices/{device_id}/posture"),
        ("put", "/v1/admin/devices/{device_id}/hardware-posture"),
        ("get", "/v1/admin/audit-log"),
        (
            "post",
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes",
        ),
        (
            "post",
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/share",
        ),
        (
            "post",
            "/v1/workspaces/{workspace_id}/resources/{resource_id}/revoke",
        ),
        ("post", "/v1/keys/exchange/session"),
        ("get", "/v1/keys/envelopes/{resource_id}"),
        ("post", "/v1/keys/envelopes/retrieve"),
        ("post", "/v1/keys/rotate"),
        ("get", "/v1/users/{user_id}/devices/public-keys"),
        ("post", "/v1/devices/{device_id}/revoke"),
        ("get", "/v1/policies/{workspace_id}/roles"),
        ("post", "/v1/policies/{workspace_id}/roles"),
        ("post", "/v1/policies/{workspace_id}/roles/revoke"),
        ("delete", "/v1/policies/{workspace_id}/roles/{user_id}"),
        ("get", "/v1/policies/{workspace_id}"),
        ("put", "/v1/policies/{workspace_id}"),
        ("get", "/v1/policies/{workspace_id}/rules"),
        ("post", "/v1/policies/{workspace_id}/rules"),
        ("put", "/v1/policies/{workspace_id}/rules/{rule_id}"),
        ("delete", "/v1/policies/{workspace_id}/rules/{rule_id}"),
    ];
    for (method, path) in expected_dpop_ops {
        let security_entries = spec["paths"][path][method]["security"]
            .as_array()
            .unwrap_or_else(|| panic!("OpenAPI operation {method} {path} missing security array"));
        let has_dpop_entry = security_entries.iter().any(|entry| {
            entry
                .as_object()
                .is_some_and(|obj| obj.contains_key("deviceId") && obj.contains_key("deviceDpop"))
        });
        assert!(
            has_dpop_entry,
            "OpenAPI operation {method} {path} must declare both deviceId and deviceDpop security"
        );
    }
}

// ---------------------------------------------------------------------------
// Live PostgreSQL 16 Integration Tests (Migration 0010, Nonce Store, Lock Order)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn postgres_migration_0010_dpop_nonce_store_and_revocation_cascade() {
    let database_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .expect("set VEIL_TEST_DATABASE_URL to run live PostgreSQL tests");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await
        .unwrap();

    let identity_store = PostgresIdentityStore::new(pool.clone());
    let key_vault = PostgresKeyVaultStore::new(pool.clone());
    let nonce_store = PostgresDpopNonceStore::new(pool.clone());

    // 1. Idempotent apply and re-apply of migrations (including 0010).
    identity_store.migrate().await.unwrap();
    identity_store.migrate().await.unwrap();

    let m10_row = sqlx::query("SELECT name FROM _veil_schema_migrations WHERE version = 10")
        .fetch_one(&pool)
        .await
        .unwrap();
    let m10_name: String = m10_row.try_get("name").unwrap();
    assert_eq!(m10_name, "0010_dpop_and_session_device_binding");

    // 2. Verify `dpop_seen_nonces` accepts a pre-enrollment `device_id` (NO FK!),
    // rejects replay while unexpired, allows reuse after expiry, and prunes cleanly.
    let now = Utc.with_ymd_and_hms(2026, 6, 20, 10, 0, 0).unwrap();
    let pre_enroll_dev = DeviceId::new(format!("dev_pre_{}", Uuid::new_v4().simple())).unwrap();
    let nonce_hash = [0xABu8; 32];
    let exp = now + TimeDelta::seconds(120);

    nonce_store
        .check_and_insert_nonce(&pre_enroll_dev, nonce_hash, exp, now)
        .await
        .unwrap();
    assert_eq!(
        nonce_store
            .check_and_insert_nonce(
                &pre_enroll_dev,
                nonce_hash,
                exp,
                now + TimeDelta::seconds(30)
            )
            .await,
        Err(ServerError::DpopReplayDetected)
    );
    // After expiry, same (device_id, nonce_hash) is atomically reusable.
    let after_exp = exp + TimeDelta::seconds(1);
    nonce_store
        .check_and_insert_nonce(
            &pre_enroll_dev,
            nonce_hash,
            after_exp + TimeDelta::seconds(120),
            after_exp,
        )
        .await
        .unwrap();
    let pruned = nonce_store
        .prune_expired(after_exp + TimeDelta::seconds(121))
        .await
        .unwrap();
    assert!(pruned >= 1);

    // 3. Create account, enroll v3 device with Ed25519 key, verify CHECK constraint & round-trip.
    let uid = UserId::new(format!("usr_pg10_{}", Uuid::new_v4().simple())).unwrap();
    identity_store
        .create_account(veil_server::store::AccountRecord {
            user_id: uid.clone(),
            username: format!("{}@veil.test", uid.as_str()),
            password_hash: "$argon2id$dummy".to_owned(),
            role: AccountRole::User,
            status: AccountStatus::Active,
            credentials_version: 1,
            created_at: now,
            updated_at: now,
            status_changed_at: None,
        })
        .await
        .unwrap();

    let kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dpk = dsk.verifying_key().unwrap();
    let dev_1 = DeviceId::new(format!("dev_pg10_1_{}", Uuid::new_v4().simple())).unwrap();
    let dev_2 = DeviceId::new(format!("dev_pg10_2_{}", Uuid::new_v4().simple())).unwrap();
    let dev_del = DeviceId::new(format!("dev_pg10_del_{}", Uuid::new_v4().simple())).unwrap();

    for (did, ed_pk) in [
        (&dev_1, Some(*dpk.as_bytes())),
        (&dev_2, Some(*dpk.as_bytes())),
        (&dev_del, Some(*dpk.as_bytes())),
    ] {
        let saved = key_vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: did.clone(),
                user_id: uid.clone(),
                public_key_x25519: *kp.public_key().as_bytes(),
                public_key_mlkem768: None,
                public_key_ed25519: ed_pk,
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
        assert_eq!(saved.public_key_ed25519, ed_pk);
    }

    let summary = key_vault
        .summarize_user_active_dpop_devices(&uid)
        .await
        .unwrap();
    assert_eq!(summary.active_devices, 3);
    assert_eq!(summary.active_ed25519_devices, 3);

    // 4. Create 3 sessions + step-up assertions, bind each to a device.
    let limits = SessionCreationLimits {
        max_active_per_user: 16,
        max_retained_per_user: 64,
    };
    let mut sids = Vec::new();
    let mut su_hashes = Vec::new();
    for (idx, did) in [&dev_1, &dev_2, &dev_del].into_iter().enumerate() {
        let sid = Uuid::new_v4();
        let idx_u8 = u8::try_from(idx + 1).unwrap();
        let a_hash = sha256_digest(&[idx_u8, 1, 2, 3]);
        let r_hash = sha256_digest(&[idx_u8, 4, 5, 6]);
        let su_hash = sha256_digest(&[idx_u8, 7, 8, 9]);
        identity_store
            .create_session(
                SessionRecord {
                    session_id: sid,
                    user_id: uid.clone(),
                    device_id: None,
                    access_token_hash: a_hash,
                    refresh_token_hash: r_hash,
                    access_expires_at: now + TimeDelta::seconds(900),
                    refresh_expires_at: now + TimeDelta::seconds(3600),
                    revoked_at: None,
                    created_at: now,
                    last_refreshed_at: None,
                },
                1,
                limits,
            )
            .await
            .unwrap();
        identity_store
            .create_step_up_assertion(veil_server::store::StepUpRecord {
                assertion_id: Uuid::new_v4(),
                session_id: sid,
                user_id: uid.clone(),
                token_hash: su_hash,
                verified_time_step: i64::from(idx_u8),
                issued_at: now,
                expires_at: now + TimeDelta::seconds(300),
                revoked_at: None,
            })
            .await
            .unwrap();
        identity_store
            .bind_session_device(sid, &uid, did)
            .await
            .unwrap();
        // Idempotent re-bind to same device succeeds; binding to different device fails!
        identity_store
            .bind_session_device(sid, &uid, did)
            .await
            .unwrap();
        let other = if did == &dev_1 { &dev_2 } else { &dev_1 };
        assert_eq!(
            identity_store.bind_session_device(sid, &uid, other).await,
            Err(ServerError::DpopSessionDeviceMismatch)
        );
        // [M-1] Rotating a bound session with `require_unbound = true` MUST fail closed
        // with `DpopProofMissing` without mutating the refresh token hash.
        assert_eq!(
            identity_store
                .rotate_session_tokens(SessionRotation {
                    session_id: sid,
                    expected_refresh_hash: r_hash,
                    new_access_hash: [0x99u8; 32],
                    new_refresh_hash: [0x98u8; 32],
                    new_access_expires_at: now + TimeDelta::seconds(1800),
                    new_refresh_expires_at: now + TimeDelta::seconds(7200),
                    now: now + TimeDelta::seconds(1),
                    require_unbound: true,
                })
                .await,
            Err(ServerError::DpopProofMissing)
        );
        sids.push((sid, a_hash));
        su_hashes.push(su_hash);
    }

    // 5. Verify `sessions.device_id ON DELETE SET NULL` when `dev_del` row is deleted.
    sqlx::query("DELETE FROM device_public_keys WHERE device_id = $1")
        .bind(dev_del.as_str())
        .execute(&pool)
        .await
        .unwrap();
    let sess_del = identity_store
        .find_session_by_access_hash(&sids[2].1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sess_del.device_id, None);

    // 6. Verify `PostgresKeyVaultStore::revoke_device_key` atomically revokes bound session + step-up!
    key_vault
        .revoke_device_key(&dev_1, now + TimeDelta::seconds(5))
        .await
        .unwrap();
    let s1 = identity_store
        .find_session_by_access_hash(&sids[0].1)
        .await
        .unwrap()
        .unwrap();
    assert!(
        s1.revoked_at.is_some(),
        "bound session for dev_1 must be revoked"
    );
    let su1 = identity_store
        .find_step_up_by_token_hash(&su_hashes[0])
        .await
        .unwrap()
        .unwrap();
    assert!(
        su1.revoked_at.is_some(),
        "step-up assertion for dev_1 must be revoked"
    );

    // dev_2's session is still active!
    let s2_before = identity_store
        .find_session_by_access_hash(&sids[1].1)
        .await
        .unwrap()
        .unwrap();
    assert!(s2_before.revoked_at.is_none());

    // 7. Verify `PostgresKeyVaultStore::revoke_all_user_keys` atomically revokes remaining sessions + step-ups!
    key_vault
        .revoke_all_user_keys(&uid, now + TimeDelta::seconds(10))
        .await
        .unwrap();
    let s2_after = identity_store
        .find_session_by_access_hash(&sids[1].1)
        .await
        .unwrap()
        .unwrap();
    assert!(
        s2_after.revoked_at.is_some(),
        "session for dev_2 must be revoked by revoke_all_user_keys"
    );
    let step_up2_after = identity_store
        .find_step_up_by_token_hash(&su_hashes[1])
        .await
        .unwrap()
        .unwrap();
    assert!(
        step_up2_after.revoked_at.is_some(),
        "step-up for dev_2 must be revoked by revoke_all_user_keys"
    );
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via VEIL_TEST_DATABASE_URL"]
async fn postgres_concurrent_session_binding_and_revocation_zero_deadlocks() {
    let database_url = std::env::var("VEIL_TEST_DATABASE_URL")
        .expect("set VEIL_TEST_DATABASE_URL to run live PostgreSQL tests");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(16)
        .connect(&database_url)
        .await
        .unwrap();

    let identity_store = Arc::new(PostgresIdentityStore::new(pool.clone()));
    let key_vault = Arc::new(PostgresKeyVaultStore::new(pool.clone()));
    identity_store.migrate().await.unwrap();

    let now = Utc.with_ymd_and_hms(2026, 6, 20, 12, 0, 0).unwrap();
    let kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dpk = dsk.verifying_key().unwrap();

    // Run 12 high-contention rounds racing:
    // - `bind_session_device` (Level 4 FOR SHARE -> Level 5 UPDATE sessions)
    // - `revoke_device_key` (Level 3b accounts FOR SHARE -> Level 4 FOR UPDATE -> Level 5)
    // - `revoke_all_user_keys` (Level 3b -> Level 4 sorted ASC -> Level 5)
    // - `register_device_key` (Level 3b FOR NO KEY UPDATE -> Level 4 INSERT)
    // - `rotate_password_hash` (Level 3b FOR UPDATE -> Level 5 sessions/step_ups)
    for round in 0..12u32 {
        let uid = UserId::new(format!("usr_race_{round}_{}", Uuid::new_v4().simple())).unwrap();
        identity_store
            .create_account(veil_server::store::AccountRecord {
                user_id: uid.clone(),
                username: format!("{}@veil.test", uid.as_str()),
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

        let dev_a =
            DeviceId::new(format!("dev_race_a_{round}_{}", Uuid::new_v4().simple())).unwrap();
        let dev_b =
            DeviceId::new(format!("dev_race_b_{round}_{}", Uuid::new_v4().simple())).unwrap();
        for did in [&dev_a, &dev_b] {
            key_vault
                .register_device_key(DevicePublicKeyRecord {
                    device_id: did.clone(),
                    user_id: uid.clone(),
                    public_key_x25519: *kp.public_key().as_bytes(),
                    public_key_mlkem768: None,
                    public_key_ed25519: Some(*dpk.as_bytes()),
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
        }

        let limits = SessionCreationLimits {
            max_active_per_user: 16,
            max_retained_per_user: 64,
        };
        let mut sids = Vec::new();
        for s_idx in 0..4u8 {
            let sid = Uuid::new_v4();
            let seed = format!("{round}:{s_idx}:{}", Uuid::new_v4().simple());
            identity_store
                .create_session(
                    SessionRecord {
                        session_id: sid,
                        user_id: uid.clone(),
                        device_id: None,
                        access_token_hash: sha256_digest(format!("a:{seed}").as_bytes()),
                        refresh_token_hash: sha256_digest(format!("r:{seed}").as_bytes()),
                        access_expires_at: now + TimeDelta::seconds(900),
                        refresh_expires_at: now + TimeDelta::seconds(3600),
                        revoked_at: None,
                        created_at: now,
                        last_refreshed_at: None,
                    },
                    1,
                    limits,
                )
                .await
                .unwrap();
            sids.push(sid);
        }

        let barrier = Arc::new(tokio::sync::Barrier::new(9));
        let mut handles = Vec::new();

        // 4 concurrent `bind_session_device` tasks across dev_a / dev_b
        for (i, sid) in sids.iter().copied().enumerate() {
            let id_store = Arc::clone(&identity_store);
            let u = uid.clone();
            let d = if i % 2 == 0 {
                dev_a.clone()
            } else {
                dev_b.clone()
            };
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id_store.bind_session_device(sid, &u, &d).await;
                if let Err(ServerError::Internal(ref msg)) = res {
                    assert!(
                        !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
                        "PostgreSQL deadlock detected in bind_session_device: {msg}"
                    );
                }
            }));
        }

        // Concurrent `revoke_sessions_for_device` on dev_b (Level 3b -> 4 -> 5)
        {
            let id_store = Arc::clone(&identity_store);
            let d = dev_b.clone();
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id_store
                    .revoke_sessions_for_device(&d, now + TimeDelta::seconds(1))
                    .await;
                if let Err(ServerError::Internal(ref msg)) = res {
                    assert!(
                        !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
                        "PostgreSQL deadlock detected in revoke_sessions_for_device: {msg}"
                    );
                }
            }));
        }

        // Concurrent `revoke_device_key` on dev_a
        {
            let kv = Arc::clone(&key_vault);
            let d = dev_a.clone();
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv.revoke_device_key(&d, now + TimeDelta::seconds(1)).await;
                if let Err(ServerError::Internal(ref msg)) = res {
                    assert!(
                        !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
                        "PostgreSQL deadlock detected in revoke_device_key: {msg}"
                    );
                }
            }));
        }

        // Concurrent `revoke_all_user_keys`
        {
            let kv = Arc::clone(&key_vault);
            let u = uid.clone();
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .revoke_all_user_keys(&u, now + TimeDelta::seconds(2))
                    .await;
                if let Err(ServerError::Internal(ref msg)) = res {
                    assert!(
                        !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
                        "PostgreSQL deadlock detected in revoke_all_user_keys: {msg}"
                    );
                }
            }));
        }

        // Concurrent `register_device_key` on a fresh dev_c
        {
            let kv = Arc::clone(&key_vault);
            let u = uid.clone();
            let pk_x = *kp.public_key().as_bytes();
            let pk_ed = *dpk.as_bytes();
            let dev_c =
                DeviceId::new(format!("dev_race_c_{round}_{}", Uuid::new_v4().simple())).unwrap();
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = kv
                    .register_device_key(DevicePublicKeyRecord {
                        device_id: dev_c,
                        user_id: u,
                        public_key_x25519: pk_x,
                        public_key_mlkem768: None,
                        public_key_ed25519: Some(pk_ed),
                        algorithm: DevicePublicKeyAlgorithm::X25519,
                        trust_posture: DeviceTrustPosture::Trusted,
                        hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                        label: None,
                        status: DeviceKeyStatus::Active,
                        enrolled_at: now,
                        revoked_at: None,
                    })
                    .await;
                if let Err(ServerError::Internal(ref msg)) = res {
                    assert!(
                        !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
                        "PostgreSQL deadlock detected in register_device_key: {msg}"
                    );
                }
            }));
        }

        // Concurrent `rotate_password_hash`
        {
            let id_store = Arc::clone(&identity_store);
            let u = uid.clone();
            let keep_sid = sids[0];
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let res = id_store
                    .rotate_password_hash(PasswordRotation {
                        user_id: u,
                        expected_credentials_version: 1,
                        new_password_hash: "$argon2id$v2".to_owned(),
                        keep_session_id: keep_sid,
                        step_up_assertion_id: None,
                        now: now + TimeDelta::seconds(3),
                    })
                    .await;
                if let Err(ServerError::Internal(ref msg)) = res {
                    assert!(
                        !msg.contains("40P01") && !msg.to_ascii_lowercase().contains("deadlock"),
                        "PostgreSQL deadlock detected in rotate_password_hash: {msg}"
                    );
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        // Critical TOCTOU post-condition invariant: ZERO active (`revoked_at IS NULL`) sessions
        // may EVER remain bound to a `status = 'revoked'` device!
        let bad_row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS bad_cnt \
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
        let bad_cnt: i64 = bad_row.try_get("bad_cnt").unwrap();
        assert_eq!(
            bad_cnt, 0,
            "TOCTOU violation on round {round}: active session left bound to revoked device!"
        );
    }
}

#[tokio::test]
async fn in_memory_store_parity_bind_to_revoked_device_and_atomic_revocation_cascade() {
    let (identity_store, key_vault) = InMemoryIdentityStore::new_linked_pair(16);
    let now = Utc.with_ymd_and_hms(2026, 12, 12, 12, 0, 0).unwrap();

    let alice = UserId::new("usr_mem_parity_alice").unwrap();
    let bob = UserId::new("usr_mem_parity_bob").unwrap();
    for (uid, uname) in [(&alice, "mem_alice@veil.test"), (&bob, "mem_bob@veil.test")] {
        identity_store
            .create_account(veil_server::store::AccountRecord {
                user_id: uid.clone(),
                username: uname.to_owned(),
                password_hash: "$argon2id$test".to_owned(),
                role: AccountRole::User,
                status: AccountStatus::Active,
                credentials_version: 1,
                created_at: now,
                updated_at: now,
                status_changed_at: Some(now),
            })
            .await
            .unwrap();
    }

    let alice_kp_1 = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let alice_kp_2 = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let bob_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let alice_dsk_1 = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let alice_dsk_2 = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let bob_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();

    let alice_dev_1 = DeviceId::new("dev_mem_a1").unwrap();
    let alice_dev_2 = DeviceId::new("dev_mem_a2").unwrap();
    let bob_dev = DeviceId::new("dev_mem_b1").unwrap();
    let missing_dev = DeviceId::new("dev_mem_missing").unwrap();

    for (did, uid, kp, dsk) in [
        (&alice_dev_1, &alice, &alice_kp_1, &alice_dsk_1),
        (&alice_dev_2, &alice, &alice_kp_2, &alice_dsk_2),
        (&bob_dev, &bob, &bob_kp, &bob_dsk),
    ] {
        key_vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: did.clone(),
                user_id: uid.clone(),
                public_key_x25519: *kp.public_key().as_bytes(),
                public_key_mlkem768: None,
                public_key_ed25519: Some(*dsk.verifying_key().unwrap().as_bytes()),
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
    }

    let limits = SessionCreationLimits {
        max_active_per_user: 16,
        max_retained_per_user: 64,
    };
    let sid_1 = Uuid::new_v4();
    let sid_2 = Uuid::new_v4();
    let sid_unbound = Uuid::new_v4();
    let access_hash_1 = sha256_digest(b"mem-a1-access");
    let access_hash_2 = sha256_digest(b"mem-a2-access");
    let unbound_access_hash = sha256_digest(b"mem-au-access");
    let step_up_hash_1 = sha256_digest(b"mem-a1-su");
    let step_up_hash_2 = sha256_digest(b"mem-a2-su");

    for (sid, a_hash, r_seed) in [
        (sid_1, access_hash_1, b"r-a1".as_slice()),
        (sid_2, access_hash_2, b"r-a2".as_slice()),
        (sid_unbound, unbound_access_hash, b"r-au".as_slice()),
    ] {
        identity_store
            .create_session(
                SessionRecord {
                    session_id: sid,
                    user_id: alice.clone(),
                    device_id: None,
                    access_token_hash: a_hash,
                    refresh_token_hash: sha256_digest(r_seed),
                    access_expires_at: now + TimeDelta::seconds(900),
                    refresh_expires_at: now + TimeDelta::seconds(3600),
                    revoked_at: None,
                    created_at: now,
                    last_refreshed_at: None,
                },
                1,
                limits,
            )
            .await
            .unwrap();
    }
    for (sid, su_hash, step) in [(sid_1, step_up_hash_1, 1), (sid_2, step_up_hash_2, 2)] {
        identity_store
            .create_step_up_assertion(StepUpRecord {
                assertion_id: Uuid::new_v4(),
                session_id: sid,
                user_id: alice.clone(),
                token_hash: su_hash,
                verified_time_step: step,
                issued_at: now,
                expires_at: now + TimeDelta::seconds(300),
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    // 1. Binding to nonexistent or foreign device fails atomically with `DpopDeviceRevoked`.
    assert_eq!(
        identity_store
            .bind_session_device(sid_1, &alice, &missing_dev)
            .await,
        Err(ServerError::DpopDeviceRevoked)
    );
    assert_eq!(
        identity_store
            .bind_session_device(sid_1, &alice, &bob_dev)
            .await,
        Err(ServerError::DpopDeviceRevoked)
    );

    // 2. Bind sid_1 -> alice_dev_1 and sid_2 -> alice_dev_2 cleanly.
    identity_store
        .bind_session_device(sid_1, &alice, &alice_dev_1)
        .await
        .unwrap();
    identity_store
        .bind_session_device(sid_2, &alice, &alice_dev_2)
        .await
        .unwrap();

    // 3. `InMemoryKeyVaultStore::revoke_device_key` atomically cascades to sid_1 & step_up_hash_1
    // WITHOUT touching sid_2 or step_up_hash_2!
    key_vault
        .revoke_device_key(&alice_dev_1, now + TimeDelta::seconds(10))
        .await
        .unwrap();
    assert!(
        identity_store
            .find_session_by_access_hash(&access_hash_1)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        identity_store
            .find_step_up_by_token_hash(&step_up_hash_1)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        identity_store
            .find_session_by_access_hash(&access_hash_2)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert!(
        identity_store
            .find_step_up_by_token_hash(&step_up_hash_2)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );

    // 4. Attempting to bind an unbound session to the now-revoked `alice_dev_1` fails closed!
    assert_eq!(
        identity_store
            .bind_session_device(sid_unbound, &alice, &alice_dev_1)
            .await,
        Err(ServerError::DpopDeviceRevoked)
    );

    // 5. `InMemoryKeyVaultStore::revoke_all_user_keys` atomically cascades to ALL remaining
    // user sessions (both bound `sid_2` and unbound `sid_unbound`) and step-ups!
    key_vault
        .revoke_all_user_keys(&alice, now + TimeDelta::seconds(20))
        .await
        .unwrap();
    assert!(
        identity_store
            .find_session_by_access_hash(&access_hash_2)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        identity_store
            .find_session_by_access_hash(&unbound_access_hash)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        identity_store
            .find_step_up_by_token_hash(&step_up_hash_2)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
}

#[tokio::test]
async fn refresh_unbound_to_bound_toctou_and_4kib_limit_and_rate_limit() {
    // 1. Direct InMemory store test for [M-1] unbound-to-bound session TOCTOU guard.
    let (identity_store, key_vault) = InMemoryIdentityStore::new_linked_pair(8);
    let now = Utc.with_ymd_and_hms(2026, 12, 12, 13, 0, 0).unwrap();
    let uid = UserId::new("usr_refresh_toctou").unwrap();
    identity_store
        .create_account(veil_server::store::AccountRecord {
            user_id: uid.clone(),
            username: "toctou@veil.test".to_owned(),
            password_hash: "$argon2id$test".to_owned(),
            role: AccountRole::User,
            status: AccountStatus::Active,
            credentials_version: 1,
            created_at: now,
            updated_at: now,
            status_changed_at: Some(now),
        })
        .await
        .unwrap();

    let kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let dev = DeviceId::new("dev_refresh_toctou").unwrap();
    key_vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: dev.clone(),
            user_id: uid.clone(),
            public_key_x25519: *kp.public_key().as_bytes(),
            public_key_mlkem768: None,
            public_key_ed25519: Some(*dsk.verifying_key().unwrap().as_bytes()),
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

    let sid = Uuid::new_v4();
    let r_hash = sha256_digest(b"toctou-refresh-token");
    identity_store
        .create_session(
            SessionRecord {
                session_id: sid,
                user_id: uid.clone(),
                device_id: None,
                access_token_hash: sha256_digest(b"toctou-access-token"),
                refresh_token_hash: r_hash,
                access_expires_at: now + TimeDelta::seconds(900),
                refresh_expires_at: now + TimeDelta::seconds(3600),
                revoked_at: None,
                created_at: now,
                last_refreshed_at: None,
            },
            1,
            SessionCreationLimits {
                max_active_per_user: 16,
                max_retained_per_user: 64,
            },
        )
        .await
        .unwrap();

    // Simulate concurrent device binding after `inspect_refresh_session` observed `device_id == None`.
    identity_store
        .bind_session_device(sid, &uid, &dev)
        .await
        .unwrap();

    // Rotation with `require_unbound = true` MUST fail closed with `DpopProofMissing`!
    assert_eq!(
        identity_store
            .rotate_session_tokens(SessionRotation {
                session_id: sid,
                expected_refresh_hash: r_hash,
                new_access_hash: [0x11u8; 32],
                new_refresh_hash: [0x22u8; 32],
                new_access_expires_at: now + TimeDelta::seconds(1800),
                new_refresh_expires_at: now + TimeDelta::seconds(7200),
                now: now + TimeDelta::seconds(1),
                require_unbound: true,
            })
            .await,
        Err(ServerError::DpopProofMissing)
    );
    // Refresh token hash remains intact for a legitimate DPoP-authenticated refresh (`require_unbound = false`).
    identity_store
        .rotate_session_tokens(SessionRotation {
            session_id: sid,
            expected_refresh_hash: r_hash,
            new_access_hash: [0x11u8; 32],
            new_refresh_hash: [0x22u8; 32],
            new_access_expires_at: now + TimeDelta::seconds(1800),
            new_refresh_expires_at: now + TimeDelta::seconds(7200),
            now: now + TimeDelta::seconds(2),
            require_unbound: false,
        })
        .await
        .unwrap();

    // 2. Live HTTP test for [M-3]: `POST /v1/auth/refresh` 4 KiB body limit AND auth rate limit!
    let mut cfg = ServerConfig::from_lookup(|key| match key {
        "VEIL_TOTP_ENCRYPTION_KEY" => Some("44".repeat(32)),
        "VEIL_CAPABILITY_SIGNING_KEY" => Some("77".repeat(32)),
        "VEIL_ADMIN_BOOTSTRAP_TOKEN" => Some(TEST_BOOTSTRAP_TOKEN.to_owned()),
        _ => None,
    })
    .unwrap();
    cfg.argon2 = Argon2Config::fast_for_tests();
    cfg.auth_rate_limit_max_requests = 3;
    cfg.auth_rate_limit_window_secs = 60;
    let clock = Arc::new(TestClock::new(now));
    let id_store = Arc::new(InMemoryIdentityStore::new());
    let kv_store = Arc::new(InMemoryKeyVaultStore::new());
    let state = AppState::with_stores(
        Arc::new(cfg),
        id_store,
        Arc::new(InMemoryPolicyStore::new()),
        kv_store,
        Arc::new(InMemoryAuditStore::new()),
        clock,
    )
    .unwrap();
    let app = build_router(state);
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let client = Client::new();
    let refresh_url = format!("http://{addr}/v1/auth/refresh");

    // 4 KiB + 1 byte body -> 413 PAYLOAD_TOO_LARGE (consumes rate limit slot #1).
    let oversized_body = vec![b'x'; 4 * 1024 + 1];
    let resp_413 = client
        .post(&refresh_url)
        .header("content-type", "application/json")
        .body(oversized_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Slots #2 and #3 return 401; slot #4 MUST hit 429 RATE_LIMIT_EXCEEDED!
    for _ in 0..2 {
        let r = client
            .post(&refresh_url)
            .json(&json!({ "refresh_token": "nonexistent_refresh_token" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let resp_429 = client
        .post(&refresh_url)
        .json(&json!({ "refresh_token": "nonexistent_refresh_token" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        resp_429.json::<Value>().await.unwrap()["error"]["code"],
        "AUTH_RATE_LIMITED"
    );
    handle.abort();
}

#[tokio::test]
async fn bound_session_enroll_rejected_and_global_admin_revoke_enforces_phase2_trigger_2() {
    let srv = DpopTestServer::spawn(false, 1024).await;
    let admin = srv
        .bootstrap_admin("ga_trig2_admin@veil.test", "StrongPass!GaT2Admin1")
        .await;
    let alice = srv
        .register_user("ga_trig2_alice@veil.test", "StrongPass!GaT2Alice1")
        .await;

    // Enroll legacy v2 device for admin (so admin's own account is NOT ratcheted by Trigger 3
    // and admin's session is UNBOUND).
    let _admin_v2 = srv
        .enroll_legacy_device(&admin.access_token, &admin.step_up_token, "dev_ga_admin_v2")
        .await;

    // Enroll a v3 Ed25519 device for Alice (binds Alice's session to `dev_ga_alice_v3`).
    let _alice_v3 = srv
        .enroll_v3_device(
            &alice.user_id,
            &alice.access_token,
            &alice.step_up_token,
            "dev_ga_alice_v3",
            [201u8; 16],
        )
        .await;
    let nonces_before = srv.dpop_nonces.len();

    // [M-2] Alice's already device-bound session trying to enroll a brand-new v3 device
    // with a valid self-PoP MUST fail with 403 DPOP_SESSION_DEVICE_MISMATCH and consume
    // ZERO nonce capacity!
    let attacker_kp = ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
    let attacker_signing_key = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let attacker_verifying_key = attacker_signing_key.verifying_key().unwrap();
    let attacker_enroll = build_v3_enroll_json(
        &alice.user_id,
        "dev_ga_attacker_v3",
        attacker_kp.public_key().as_bytes(),
        attacker_verifying_key.as_bytes(),
        &attacker_signing_key,
        &alice.access_token,
        &alice.step_up_token,
        srv.clock.now().timestamp(),
        [202u8; 16],
    );
    let bound_enroll_resp = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&alice.access_token)
        .header(STEP_UP_HEADER, &alice.step_up_token)
        .json(&attacker_enroll)
        .send()
        .await
        .unwrap();
    assert_eq!(bound_enroll_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        bound_enroll_resp.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_SESSION_DEVICE_MISMATCH"
    );
    assert_eq!(srv.dpop_nonces.len(), nonces_before);

    // [Low] GlobalAdmin on an UNBOUND legacy session trying to revoke Alice's v3 Ed25519
    // device via `POST /v1/devices/dev_ga_alice_v3/revoke` WITHOUT DPoP MUST fail closed
    // under Phase 2 Trigger (2) with 401 DPOP_PROOF_MISSING!
    let ga_revoke_no_dpop = srv
        .client
        .post(srv.url("/v1/devices/dev_ga_alice_v3/revoke"))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(ga_revoke_no_dpop.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        ga_revoke_no_dpop.json::<Value>().await.unwrap()["error"]["code"],
        "DPOP_PROOF_MISSING"
    );

    // Verify Alice's device is still Active via `GET /v1/devices`!
    let devices_resp: Value = srv
        .client
        .get(srv.url("/v1/devices"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let devices = devices_resp["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["device_id"], "dev_ga_alice_v3");
    assert_eq!(devices[0]["status"], "active");
}
