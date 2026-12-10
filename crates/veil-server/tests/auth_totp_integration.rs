//! End-to-end HTTP integration tests for Phase 1 Stories #15 and #16:
//! - Account registration, Argon2id login, credential rotation, session refresh & logout
//! - Immediate session & step-up invalidation upon administrative suspend/revoke
//! - RFC 6238 TOTP enrollment (otpauth URI + encrypted-at-rest seed) & confirmation
//! - Protocol-level TOTP step-up enforcement & freshness expiry on sensitive routes
//! - Monotonic time-step replay rejection & brute-force rate limiting
//! - Zero-leakage log audit proving no passwords, TOTP seeds, or session secrets are logged

// Match clippy.toml's test policy for helper methods inside integration test crates.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use chrono::{TimeZone as _, Utc};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt as _};
use veil_core::UserId;
use veil_server::{
    AccountStatus, AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, IdentityStore as _,
    InMemoryIdentityStore, STEP_UP_HEADER, SecretBytes32, SecretString, ServerConfig, TestClock,
    TotpCommitOutcome, build_router,
};

struct TestServer {
    base_url: String,
    client: Client,
    clock: Arc<TestClock>,
    store: Arc<InMemoryIdentityStore>,
    bootstrap_token: String,
    _handle: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn spawn() -> Self {
        Self::spawn_with_tls_proxy(false).await
    }

    async fn spawn_with_tls_proxy(behind_tls_proxy: bool) -> Self {
        Self::spawn_with_config(move |config| {
            config.behind_tls_proxy = behind_tls_proxy;
        })
        .await
    }

    async fn spawn_with_config(customize: impl FnOnce(&mut ServerConfig)) -> Self {
        let initial_time = Utc.timestamp_opt(1_700_000_010, 0).single().unwrap();
        let clock = Arc::new(TestClock::new(initial_time));
        let store = Arc::new(InMemoryIdentityStore::new());
        let bootstrap_token = "veil_test_bootstrap_admin_secret_999".to_owned();

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5a".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x5a; 32]);
        config.using_dev_totp_key = false;
        config.access_token_ttl_secs = 120;
        config.refresh_token_ttl_secs = 600;
        config.step_up_ttl_secs = 90;
        config.totp_max_attempts = 3;
        config.totp_rate_limit_window_secs = 180;
        config.admin_bootstrap_token = Some(SecretString::new(bootstrap_token.clone()));
        customize(&mut config);

        let state = AppState::new(
            Arc::new(config),
            Arc::clone(&store) as Arc<dyn veil_server::IdentityStore>,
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
            store,
            bootstrap_token,
            _handle: handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn register_user(&self, username: &str, password: &str) -> Value {
        let resp = self
            .client
            .post(self.url("/v1/auth/register"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        resp.json().await.unwrap()
    }

    async fn bootstrap_admin(&self, username: &str, password: &str) -> Value {
        let resp = self
            .client
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, &self.bootstrap_token)
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        resp.json().await.unwrap()
    }

    async fn login(&self, username: &str, password: &str) -> (StatusCode, Value) {
        let resp = self
            .client
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.json().await.unwrap();
        (status, body)
    }

    fn generate_totp_code(&self, secret_base32: &str) -> String {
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
}

#[tokio::test]
async fn registration_login_refresh_credential_rotation_and_logout_lifecycle() {
    let srv = TestServer::spawn().await;

    // Health check & security headers.
    let health = srv.client.get(srv.url("/v1/health")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );

    // Register user and verify duplicate username conflict.
    let reg = srv
        .register_user("Alice@Veil.Test", "InitialStrongPassword!1")
        .await;
    let user_id = reg["user_id"].as_str().unwrap().to_owned();
    assert_eq!(reg["username"], "alice@veil.test");
    assert_eq!(reg["status"], "active");

    let dup = srv
        .client
        .post(srv.url("/v1/auth/register"))
        .json(&json!({ "username": "alice@veil.test", "password": "AnotherStrongPassword!2" }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);
    let dup_body: Value = dup.json().await.unwrap();
    assert_eq!(dup_body["error"]["code"], "USERNAME_TAKEN");

    // Wrong password rejected with deterministic code.
    let (bad_status, bad_body) = srv.login("alice@veil.test", "WrongPassword12345").await;
    assert_eq!(bad_status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad_body["error"]["code"], "INVALID_CREDENTIALS");

    // Create two concurrent sessions for Alice.
    let (s1_status, session1) = srv
        .login("alice@veil.test", "InitialStrongPassword!1")
        .await;
    assert_eq!(s1_status, StatusCode::OK);
    let access1 = session1["access_token"].as_str().unwrap().to_owned();
    let refresh1 = session1["refresh_token"].as_str().unwrap().to_owned();

    let (s2_status, session2) = srv
        .login("alice@veil.test", "InitialStrongPassword!1")
        .await;
    assert_eq!(s2_status, StatusCode::OK);
    let access2 = session2["access_token"].as_str().unwrap().to_owned();

    // Rotate credentials from session 1 -> revokes session 2 immediately.
    let rotate = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access1)
        .json(&json!({
            "current_password": "InitialStrongPassword!1",
            "new_password": "RotatedStrongPassword!2"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rotate.status(), StatusCode::OK);
    let rotate_body: Value = rotate.json().await.unwrap();
    assert_eq!(rotate_body["credentials_version"], 2);
    assert_eq!(rotate_body["revoked_other_sessions"], 1);

    // Session 2 is immediately rejected.
    let s2_me = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&access2)
        .send()
        .await
        .unwrap();
    assert_eq!(s2_me.status(), StatusCode::UNAUTHORIZED);
    let s2_err: Value = s2_me.json().await.unwrap();
    assert_eq!(s2_err["error"]["code"], "SESSION_REVOKED");

    // Old password no longer works; new password works.
    let (old_pw_status, _) = srv
        .login("alice@veil.test", "InitialStrongPassword!1")
        .await;
    assert_eq!(old_pw_status, StatusCode::UNAUTHORIZED);

    // Expire access1 (TTL = 120s), verify rejected with SESSION_EXPIRED, then refresh.
    srv.clock.advance_secs(125);
    let expired_me = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&access1)
        .send()
        .await
        .unwrap();
    assert_eq!(expired_me.status(), StatusCode::UNAUTHORIZED);
    let expired_body: Value = expired_me.json().await.unwrap();
    assert_eq!(expired_body["error"]["code"], "SESSION_EXPIRED");

    let refreshed = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": refresh1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(refreshed.status(), StatusCode::OK);
    let refreshed_body: Value = refreshed.json().await.unwrap();
    let new_access = refreshed_body["access_token"].as_str().unwrap().to_owned();
    assert_ne!(new_access, access1);

    // Old refresh token can no longer be reused after rotation.
    let reuse_refresh = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": refresh1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse_refresh.status(), StatusCode::UNAUTHORIZED);

    // Logout immediately revokes the refreshed session.
    let logout = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&new_access)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);

    let after_logout = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&new_access)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
    let after_logout_body: Value = after_logout.json().await.unwrap();
    assert_eq!(after_logout_body["error"]["code"], "SESSION_REVOKED");

    // Verify stored password hash is Argon2id PHC format (not plaintext).
    let uid = UserId::new(user_id).unwrap();
    let stored = srv.store.find_account_by_id(&uid).await.unwrap().unwrap();
    assert!(stored.password_hash.starts_with("$argon2id$"));
    assert!(!stored.password_hash.contains("RotatedStrongPassword!2"));
}

#[tokio::test]
async fn totp_enrollment_step_up_middleware_replay_rejection_and_rate_limiting() {
    let srv = TestServer::spawn().await;
    let reg = srv
        .register_user("bob@veil.test", "BobSuperStrongPass!99")
        .await;
    let user_id = UserId::new(reg["user_id"].as_str().unwrap()).unwrap();

    let (status, login) = srv.login("bob@veil.test", "BobSuperStrongPass!99").await;
    assert_eq!(status, StatusCode::OK);
    let access_token = login["access_token"].as_str().unwrap().to_owned();

    // 1. Sensitive route rejected before TOTP enrollment.
    let before_enroll = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_confidential_01"))
        .bearer_auth(&access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(before_enroll.status(), StatusCode::FORBIDDEN);
    let err_body: Value = before_enroll.json().await.unwrap();
    assert_eq!(err_body["error"]["code"], "TOTP_ENROLLMENT_REQUIRED");

    // 2. Enroll TOTP -> returns otpauth:// URI & encrypts seed at rest.
    let enroll = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access_token)
        .json(&json!({ "current_password": "BobSuperStrongPass!99" }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll_body: Value = enroll.json().await.unwrap();
    let otpauth_uri = enroll_body["otpauth_uri"].as_str().unwrap();
    let secret_base32 = enroll_body["secret_base32"].as_str().unwrap().to_owned();
    assert!(otpauth_uri.starts_with("otpauth://totp/"));
    assert!(otpauth_uri.contains("issuer=Veil"));

    // Verify seed is stored encrypted at rest (ciphertext != raw seed bytes).
    let stored_totp = srv
        .store
        .find_totp_enrollment(&user_id)
        .await
        .unwrap()
        .unwrap();
    let raw_seed_bytes = Secret::Encoded(secret_base32.clone()).to_bytes().unwrap();
    assert_ne!(stored_totp.encrypted_seed, raw_seed_bytes);
    assert!(!stored_totp.confirmed);

    // 3. Confirm TOTP with a live RFC 6238 code -> returns step-up token.
    let code_t0 = srv.generate_totp_code(&secret_base32);
    let confirm = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access_token)
        .json(&json!({ "code": code_t0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm.status(), StatusCode::OK);
    let confirm_body: Value = confirm.json().await.unwrap();
    assert_eq!(confirm_body["totp_confirmed"], true);
    let step_up_token = confirm_body["step_up_token"].as_str().unwrap().to_owned();

    // 4. Sensitive route WITHOUT X-Veil-Step-Up header is rejected.
    let missing_step_up = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_confidential_01"))
        .bearer_auth(&access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_step_up.status(), StatusCode::FORBIDDEN);
    let missing_body: Value = missing_step_up.json().await.unwrap();
    assert_eq!(missing_body["error"]["code"], "TOTP_STEP_UP_REQUIRED");

    // 5. Sensitive routes WITH valid step-up token pass TOTP step-up middleware:
    //    device enrollment succeeds (200 OK) and key envelope retrieval advances past TOTP
    //    step-up into deterministic RBAC/ABAC policy enforcement (403 NO_ROLE_ASSIGNMENT).
    let valid_pk = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x11; 32]));
    let valid_pk_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        valid_pk.as_bytes(),
    );
    let device_enroll = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&access_token)
        .header(STEP_UP_HEADER, &step_up_token)
        .json(&json!({ "device_id": "dev_laptop_01", "public_key_b64": valid_pk_b64 }))
        .send()
        .await
        .unwrap();
    assert_eq!(device_enroll.status(), StatusCode::OK);

    let envelopes = srv
        .client
        .get(srv.url(
            "/v1/keys/envelopes/res_confidential_01?workspace_id=ws_test&device_id=dev_laptop_01",
        ))
        .bearer_auth(&access_token)
        .header(STEP_UP_HEADER, &step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(envelopes.status(), StatusCode::FORBIDDEN);
    let env_body: Value = envelopes.json().await.unwrap();
    assert_eq!(env_body["error"]["code"], "NO_ROLE_ASSIGNMENT");

    // 6. Replay protection: reusing code_t0 within same time-step MUST be rejected!
    let replay_same = srv
        .client
        .post(srv.url("/v1/auth/totp/verify"))
        .bearer_auth(&access_token)
        .json(&json!({ "code": code_t0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_same.status(), StatusCode::UNAUTHORIZED);
    let replay_body: Value = replay_same.json().await.unwrap();
    assert_eq!(replay_body["error"]["code"], "TOTP_REPLAY_DETECTED");

    // Even 30s later (when code_t0 is still inside the -1 skew window), replay MUST fail!
    srv.clock.advance_secs(30);
    let replay_skew = srv
        .client
        .post(srv.url("/v1/auth/totp/verify"))
        .bearer_auth(&access_token)
        .json(&json!({ "code": code_t0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_skew.status(), StatusCode::UNAUTHORIZED);
    let replay_skew_body: Value = replay_skew.json().await.unwrap();
    assert_eq!(replay_skew_body["error"]["code"], "TOTP_REPLAY_DETECTED");

    // 7. Step-up token freshness expiry (step_up_ttl_secs = 90s; advance 65s more -> 95s elapsed).
    srv.clock.advance_secs(65);
    let expired_step_up = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_confidential_01"))
        .bearer_auth(&access_token)
        .header(STEP_UP_HEADER, &step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(expired_step_up.status(), StatusCode::FORBIDDEN);
    let expired_step_up_body: Value = expired_step_up.json().await.unwrap();
    assert_eq!(
        expired_step_up_body["error"]["code"],
        "TOTP_STEP_UP_EXPIRED"
    );

    // 8. Brute-force rate limiting (totp_max_attempts = 3).
    for attempt in 0..2 {
        let wrong = srv
            .client
            .post(srv.url("/v1/auth/totp/verify"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": "000000" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            wrong.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} should return 401 before lockout"
        );
        let body: Value = wrong.json().await.unwrap();
        assert_eq!(body["error"]["code"], "TOTP_INVALID_CODE");
    }

    // 3rd failed attempt triggers 429 TOTP_RATE_LIMITED with Retry-After header.
    let lockout = srv
        .client
        .post(srv.url("/v1/auth/totp/verify"))
        .bearer_auth(&access_token)
        .json(&json!({ "code": "000000" }))
        .send()
        .await
        .unwrap();
    assert_eq!(lockout.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(lockout.headers().contains_key("retry-after"));
    let lockout_body: Value = lockout.json().await.unwrap();
    assert_eq!(lockout_body["error"]["code"], "TOTP_RATE_LIMITED");

    // Even a valid fresh code is rejected while locked out.
    let fresh_code_during_lock = srv.generate_totp_code(&secret_base32);
    let still_locked = srv
        .client
        .post(srv.url("/v1/auth/totp/verify"))
        .bearer_auth(&access_token)
        .json(&json!({ "code": fresh_code_during_lock }))
        .send()
        .await
        .unwrap();
    assert_eq!(still_locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // Advance past lockout window (180s), refresh expired access token, then verify with fresh code.
    srv.clock.advance_secs(185);
    let refresh_resp = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": login["refresh_token"].as_str().unwrap() }))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let refreshed: Value = refresh_resp.json().await.unwrap();
    let fresh_access = refreshed["access_token"].as_str().unwrap();

    let fresh_code = srv.generate_totp_code(&secret_base32);
    let verify_ok = srv
        .client
        .post(srv.url("/v1/auth/totp/verify"))
        .bearer_auth(fresh_access)
        .json(&json!({ "code": fresh_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_ok.status(), StatusCode::OK);
    let verify_body: Value = verify_ok.json().await.unwrap();
    let new_step_up = verify_body["step_up_token"].as_str().unwrap();

    let second_device_pk =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x22; 32]));
    let second_device_pk_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        second_device_pk.as_bytes(),
    );
    let post_lockout_ok = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(fresh_access)
        .header(STEP_UP_HEADER, new_step_up)
        .json(&json!({ "device_id": "dev_laptop_02", "public_key_b64": second_device_pk_b64 }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_lockout_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn account_suspension_and_revocation_immediately_invalidate_sessions_and_key_access() {
    let srv = TestServer::spawn().await;

    let _ = srv
        .bootstrap_admin("admin@veil.test", "AdminSuperSecretPass!1")
        .await;

    // Second bootstrap attempt with the same valid token must be rejected once an admin exists.
    let second_bootstrap = srv
        .client
        .post(srv.url("/v1/admin/bootstrap"))
        .header(BOOTSTRAP_TOKEN_HEADER, &srv.bootstrap_token)
        .json(&json!({
            "username": "rogue_admin@veil.test",
            "password": "RogueAdminPassword!99"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(second_bootstrap.status(), StatusCode::CONFLICT);
    let second_bootstrap_body: Value = second_bootstrap.json().await.unwrap();
    assert_eq!(
        second_bootstrap_body["error"]["code"],
        "ADMIN_ALREADY_BOOTSTRAPPED"
    );

    let (admin_status, admin_login) = srv.login("admin@veil.test", "AdminSuperSecretPass!1").await;
    assert_eq!(admin_status, StatusCode::OK);
    let admin_token = admin_login["access_token"].as_str().unwrap().to_owned();

    // Register victim user, login, enroll + confirm TOTP, confirm key envelope access works.
    let victim = srv
        .register_user("charlie@veil.test", "CharlieStrongPass!42")
        .await;
    let victim_id = victim["user_id"].as_str().unwrap().to_owned();
    let (_, victim_login) = srv.login("charlie@veil.test", "CharlieStrongPass!42").await;
    let victim_access = victim_login["access_token"].as_str().unwrap().to_owned();
    let victim_refresh = victim_login["refresh_token"].as_str().unwrap().to_owned();

    // Non-admin cannot access admin endpoints.
    let non_admin = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{victim_id}/revoke")))
        .bearer_auth(&victim_access)
        .send()
        .await
        .unwrap();
    assert_eq!(non_admin.status(), StatusCode::FORBIDDEN);
    let non_admin_body: Value = non_admin.json().await.unwrap();
    assert_eq!(non_admin_body["error"]["code"], "ADMIN_REQUIRED");

    // Admin without TOTP enrollment cannot mint new admin accounts or revoke accounts.
    let unverified_admin_create = srv
        .client
        .post(srv.url("/v1/admin/accounts"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "username": "bypass_admin@veil.test",
            "password": "BypassAdminPassword!99",
            "role": "admin"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unverified_admin_create.status(), StatusCode::FORBIDDEN);
    let unverified_body: Value = unverified_admin_create.json().await.unwrap();
    assert_eq!(unverified_body["error"]["code"], "TOTP_ENROLLMENT_REQUIRED");

    // Enroll & confirm TOTP for admin to obtain a fresh step-up assertion.
    let admin_enroll: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&admin_token)
        .json(&json!({ "current_password": "AdminSuperSecretPass!1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_secret = admin_enroll["secret_base32"].as_str().unwrap();
    let admin_code = srv.generate_totp_code(admin_secret);
    let admin_confirm: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&admin_token)
        .json(&json!({ "code": admin_code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_step_up = admin_confirm["step_up_token"].as_str().unwrap().to_owned();

    // Admin enrolled in TOTP still cannot mutate accounts without X-Veil-Step-Up header.
    let missing_admin_step_up = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{victim_id}/revoke")))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_admin_step_up.status(), StatusCode::FORBIDDEN);
    let missing_admin_body: Value = missing_admin_step_up.json().await.unwrap();
    assert_eq!(missing_admin_body["error"]["code"], "TOTP_STEP_UP_REQUIRED");

    // Enroll & confirm TOTP for victim.
    let enroll: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&victim_access)
        .json(&json!({ "current_password": "CharlieStrongPass!42" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = enroll["secret_base32"].as_str().unwrap();
    let code = srv.generate_totp_code(secret);
    let confirm: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&victim_access)
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let victim_step_up = confirm["step_up_token"].as_str().unwrap().to_owned();

    // Confirm victim can access step-up-gated device/key endpoints before revocation.
    let victim_pk = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x33; 32]));
    let victim_pk_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        victim_pk.as_bytes(),
    );
    let pre_revoke = srv
        .client
        .post(srv.url("/v1/devices/enroll"))
        .bearer_auth(&victim_access)
        .header(STEP_UP_HEADER, &victim_step_up)
        .json(&json!({ "device_id": "dev_victim_01", "public_key_b64": victim_pk_b64 }))
        .send()
        .await
        .unwrap();
    assert_eq!(pre_revoke.status(), StatusCode::OK);

    // Admin with valid TOTP step-up revokes victim account -> active sessions immediately invalidated.
    let revoke = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{victim_id}/revoke")))
        .bearer_auth(&admin_token)
        .header(STEP_UP_HEADER, &admin_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::OK);
    let revoke_body: Value = revoke.json().await.unwrap();
    assert_eq!(revoke_body["status"], "revoked");
    assert_eq!(revoke_body["revoked_sessions"], 1);

    // Victim's existing access + step-up token can NO LONGER fetch key envelopes.
    let post_revoke_keys = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_doc_99?workspace_id=ws_doc&device_id=dev_victim_01"))
        .bearer_auth(&victim_access)
        .header(STEP_UP_HEADER, &victim_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(post_revoke_keys.status(), StatusCode::FORBIDDEN);
    let post_revoke_body: Value = post_revoke_keys.json().await.unwrap();
    assert_eq!(post_revoke_body["error"]["code"], "ACCOUNT_REVOKED");

    // Victim cannot refresh session or log back in.
    let refresh_after_revoke = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": victim_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_after_revoke.status(), StatusCode::FORBIDDEN);

    let (relogin_status, relogin_body) =
        srv.login("charlie@veil.test", "CharlieStrongPass!42").await;
    assert_eq!(relogin_status, StatusCode::FORBIDDEN);
    assert_eq!(relogin_body["error"]["code"], "ACCOUNT_REVOKED");

    // Permanently revoked account cannot be reactivated.
    let reactivate = srv
        .client
        .post(srv.url(&format!("/v1/admin/accounts/{victim_id}/activate")))
        .bearer_auth(&admin_token)
        .header(STEP_UP_HEADER, &admin_step_up)
        .send()
        .await
        .unwrap();
    assert_eq!(reactivate.status(), StatusCode::CONFLICT);
    let reactivate_body: Value = reactivate.json().await.unwrap();
    assert_eq!(
        reactivate_body["error"]["code"],
        "ACCOUNT_PERMANENTLY_REVOKED"
    );

    // Verify stored account status is Revoked.
    let uid = UserId::new(victim_id).unwrap();
    let stored = srv.store.find_account_by_id(&uid).await.unwrap().unwrap();
    assert_eq!(stored.status, AccountStatus::Revoked);
}

#[tokio::test]
async fn concurrent_refresh_token_replay_allows_only_one_rotation() {
    let srv = TestServer::spawn().await;
    srv.register_user("race_user@veil.test", "RaceStrongPass!123")
        .await;
    let (_, login) = srv.login("race_user@veil.test", "RaceStrongPass!123").await;
    let refresh_token = login["refresh_token"].as_str().unwrap().to_owned();

    let url = srv.url("/v1/auth/refresh");
    let req1 = srv
        .client
        .post(&url)
        .json(&json!({ "refresh_token": &refresh_token }))
        .send();
    let req2 = srv
        .client
        .post(&url)
        .json(&json!({ "refresh_token": &refresh_token }))
        .send();
    let req3 = srv
        .client
        .post(&url)
        .json(&json!({ "refresh_token": &refresh_token }))
        .send();

    let (r1, r2, r3) = tokio::join!(req1, req2, req3);
    let statuses = [
        r1.unwrap().status(),
        r2.unwrap().status(),
        r3.unwrap().status(),
    ];
    let ok_count = statuses.iter().filter(|&&s| s == StatusCode::OK).count();
    let unauth_count = statuses
        .iter()
        .filter(|&&s| s == StatusCode::UNAUTHORIZED)
        .count();

    assert_eq!(
        ok_count, 1,
        "exactly one concurrent refresh must succeed: {statuses:?}"
    );
    assert_eq!(
        unauth_count, 2,
        "all duplicate concurrent refreshes must fail with 401: {statuses:?}"
    );
}

#[tokio::test]
async fn atomic_totp_commit_rejects_when_locked_out() {
    let srv = TestServer::spawn().await;
    let reg = srv
        .register_user("lock_race@veil.test", "LockRaceStrongPass!1")
        .await;
    let user_id = UserId::new(reg["user_id"].as_str().unwrap()).unwrap();
    let (_, login) = srv
        .login("lock_race@veil.test", "LockRaceStrongPass!1")
        .await;
    let access = login["access_token"].as_str().unwrap();

    let enroll: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(access)
        .json(&json!({ "current_password": "LockRaceStrongPass!1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = enroll["secret_base32"].as_str().unwrap();
    let code = srv.generate_totp_code(secret);
    let confirm = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(access)
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm.status(), StatusCode::OK);

    // Lock the account via 3 failed attempts bound to the confirmed enrollment generation.
    let enrollment_gen = srv
        .store
        .find_totp_enrollment(&user_id)
        .await
        .unwrap()
        .unwrap()
        .enrollment_generation;
    let now = srv.clock.now();
    for _ in 0..3 {
        let _ = srv
            .store
            .record_totp_failure(&user_id, enrollment_gen, now, 3, 180)
            .await
            .unwrap();
    }

    // Even with a strictly newer time-step, atomic record_totp_success must refuse while locked.
    let future_step = (now.timestamp() / 30) + 5;
    let outcome = srv
        .store
        .record_totp_success(&user_id, enrollment_gen, None, future_step, false, now)
        .await
        .unwrap();
    assert!(matches!(outcome, TotpCommitOutcome::RateLimited { .. }));
}

#[tokio::test]
async fn hsts_and_health_reflect_explicit_tls_proxy_posture() {
    // Plaintext HTTP without reverse-proxy TLS must NOT emit HSTS and reports false.
    let plain_srv = TestServer::spawn_with_tls_proxy(false).await;
    let plain_resp = plain_srv
        .client
        .get(plain_srv.url("/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_resp.status(), StatusCode::OK);
    assert!(
        !plain_resp
            .headers()
            .contains_key("strict-transport-security")
    );
    let plain_body: Value = plain_resp.json().await.unwrap();
    assert_eq!(plain_body["tls_terminated_by_proxy"], false);

    // Explicit behind_tls_proxy=true emits HSTS and reports tls_terminated_by_proxy: true.
    let proxy_srv = TestServer::spawn_with_tls_proxy(true).await;
    let proxy_resp = proxy_srv
        .client
        .get(proxy_srv.url("/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_resp.status(), StatusCode::OK);
    assert!(
        proxy_resp
            .headers()
            .contains_key("strict-transport-security")
    );
    let proxy_body: Value = proxy_resp.json().await.unwrap();
    assert_eq!(proxy_body["tls_terminated_by_proxy"], true);
}

#[derive(Clone, Default)]
struct LogCaptureLayer {
    logs: Arc<Mutex<Vec<String>>>,
}

struct FieldVisitor(String);

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, "{}={value:?} ", field.name());
    }
}

impl<S: Subscriber> Layer<S> for LogCaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = FieldVisitor(String::new());
        event.record(&mut visitor);
        self.logs.lock().unwrap().push(visitor.0);
    }
}

#[tokio::test]
async fn no_passwords_totp_seeds_or_session_secrets_are_ever_logged() {
    let capture = LogCaptureLayer::default();
    let captured_logs = Arc::clone(&capture.logs);
    let subscriber = tracing_subscriber::registry().with(capture);
    let _guard = tracing::subscriber::set_default(subscriber);

    let srv = TestServer::spawn().await;
    let pw1 = "UniqueSentinelPassword_Alpha_98765!";
    let pw2 = "UniqueSentinelPassword_Beta_54321!";

    srv.register_user("audit_user@veil.test", pw1).await;
    let (_, login) = srv.login("audit_user@veil.test", pw1).await;
    let access = login["access_token"].as_str().unwrap().to_owned();
    let refresh = login["refresh_token"].as_str().unwrap().to_owned();

    let enroll: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret_base32 = enroll["secret_base32"].as_str().unwrap().to_owned();
    let otpauth_uri = enroll["otpauth_uri"].as_str().unwrap().to_owned();
    let code = srv.generate_totp_code(&secret_base32);

    let confirm: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access)
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let step_up = confirm["step_up_token"].as_str().unwrap().to_owned();

    let rotate_resp = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access)
        .header(STEP_UP_HEADER, &step_up)
        .json(&json!({ "current_password": pw1, "new_password": pw2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(rotate_resp.status(), StatusCode::OK);

    let _ = srv
        .client
        .get(srv.url("/v1/keys/envelopes/res_audit_01"))
        .bearer_auth(&access)
        .header(STEP_UP_HEADER, &step_up)
        .send()
        .await
        .unwrap();

    let all_logs = captured_logs.lock().unwrap().join("\n");
    assert_ne!(
        all_logs, "",
        "expected tracing events to be captured during audit test"
    );
    for forbidden in [
        pw1,
        pw2,
        access.as_str(),
        refresh.as_str(),
        step_up.as_str(),
        secret_base32.as_str(),
        otpauth_uri.as_str(),
    ] {
        assert!(
            !all_logs.contains(forbidden),
            "secret leaked into server logs: {forbidden}"
        );
    }
}

#[tokio::test]
async fn refresh_token_logout_revokes_expired_access_session_and_fails_closed() {
    let srv = TestServer::spawn().await;
    let password = "RefreshLogoutStrongPass!2026";
    let reg = srv
        .register_user("refresh_logout@veil.test", password)
        .await;
    let user_id = reg["user_id"].as_str().unwrap().to_owned();

    // 1. Empty-body Bearer logout remains 100% compatible.
    let (s0_status, s0) = srv.login("refresh_logout@veil.test", password).await;
    assert_eq!(s0_status, StatusCode::OK);
    let s0_access = s0["access_token"].as_str().unwrap().to_owned();
    let s0_refresh = s0["refresh_token"].as_str().unwrap().to_owned();
    let bearer_out = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&s0_access)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_out.status(), StatusCode::NO_CONTENT);
    let s0_refresh_after = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": s0_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(s0_refresh_after.status(), StatusCode::UNAUTHORIZED);

    // 2. Expired access + valid refresh (no Bearer header) revokes session and step-up.
    let (s1_status, s1) = srv.login("refresh_logout@veil.test", password).await;
    assert_eq!(s1_status, StatusCode::OK);
    let s1_access = s1["access_token"].as_str().unwrap().to_owned();
    let s1_refresh = s1["refresh_token"].as_str().unwrap().to_owned();

    // Advance past access_token_ttl_secs (120s) while staying within refresh_token_ttl_secs (600s).
    srv.clock.advance_secs(121);
    let me_expired = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&s1_access)
        .send()
        .await
        .unwrap();
    assert_eq!(me_expired.status(), StatusCode::UNAUTHORIZED);

    // Bearer-only logout with expired access token fails closed with 401.
    let bearer_expired_logout = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&s1_access)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer_expired_logout.status(), StatusCode::UNAUTHORIZED);

    // Refresh-token-authenticated logout revokes the expired-access session with 204.
    let refresh_logout = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .json(&json!({ "refresh_token": s1_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_logout.status(), StatusCode::NO_CONTENT);

    // Subsequent refresh and re-logout must fail closed with 401 SESSION_REVOKED.
    let refresh_after = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": s1_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh_after.status(), StatusCode::UNAUTHORIZED);
    let refresh_after_body: Value = refresh_after.json().await.unwrap();
    assert_eq!(refresh_after_body["error"]["code"], "SESSION_REVOKED");

    let repeat_logout = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .json(&json!({ "refresh_token": s1_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(repeat_logout.status(), StatusCode::UNAUTHORIZED);

    // 3. Expired access + valid refresh for the SAME session revokes cleanly.
    let (s2_status, s2) = srv.login("refresh_logout@veil.test", password).await;
    assert_eq!(s2_status, StatusCode::OK);
    let s2_access = s2["access_token"].as_str().unwrap().to_owned();
    let s2_refresh = s2["refresh_token"].as_str().unwrap().to_owned();
    srv.clock.advance_secs(121);
    let dual_same = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&s2_access)
        .json(&json!({ "refresh_token": s2_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(dual_same.status(), StatusCode::NO_CONTENT);

    // 4. Cross-session mismatch (Bearer from S3 + refresh_token from S4) fails closed
    //    and revokes NEITHER session!
    let (s3_status, s3) = srv.login("refresh_logout@veil.test", password).await;
    assert_eq!(s3_status, StatusCode::OK);
    let s3_access = s3["access_token"].as_str().unwrap().to_owned();
    let (s4_status, s4) = srv.login("refresh_logout@veil.test", password).await;
    assert_eq!(s4_status, StatusCode::OK);
    let s4_access = s4["access_token"].as_str().unwrap().to_owned();
    let s4_refresh = s4["refresh_token"].as_str().unwrap().to_owned();

    let mismatch_valid = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&s3_access)
        .json(&json!({ "refresh_token": s4_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_valid.status(), StatusCode::UNAUTHORIZED);

    // Both S3 and S4 MUST remain active.
    assert_eq!(
        srv.client
            .get(srv.url("/v1/auth/me"))
            .bearer_auth(&s3_access)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        srv.client
            .get(srv.url("/v1/auth/me"))
            .bearer_auth(&s4_access)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Also test revoked Bearer (S0) + valid refresh_token (S4) -> 401, S4 untouched.
    let revoked_bearer_mismatch = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&s0_access)
        .json(&json!({ "refresh_token": s4_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_bearer_mismatch.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        srv.client
            .get(srv.url("/v1/auth/me"))
            .bearer_auth(&s4_access)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Also test malformed Authorization header even with valid refresh_token -> 401, S4 untouched.
    let bad_auth = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .header(reqwest::header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
        .json(&json!({ "refresh_token": s4_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        srv.client
            .get(srv.url("/v1/auth/me"))
            .bearer_auth(&s4_access)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Also test expired (unrevoked) Bearer (S3) + valid refresh_token from another session (S5)
    // -> 401 and S5 remains active!
    srv.clock.advance_secs(121);
    let (s5_status, s5) = srv.login("refresh_logout@veil.test", password).await;
    assert_eq!(s5_status, StatusCode::OK);
    let s5_access = s5["access_token"].as_str().unwrap().to_owned();
    let s5_refresh = s5["refresh_token"].as_str().unwrap().to_owned();
    let expired_bearer_mismatch = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .bearer_auth(&s3_access)
        .json(&json!({ "refresh_token": s5_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(expired_bearer_mismatch.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        srv.client
            .get(srv.url("/v1/auth/me"))
            .bearer_auth(&s5_access)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 5. Fail-closed negative cases: missing creds, empty refresh, unknown refresh, bad JSON,
    //    oversized body, and expired refresh token.
    assert_eq!(
        srv.client
            .post(srv.url("/v1/auth/logout"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        srv.client
            .post(srv.url("/v1/auth/logout"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        srv.client
            .post(srv.url("/v1/auth/logout"))
            .json(&json!({ "refresh_token": "   " }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        srv.client
            .post(srv.url("/v1/auth/logout"))
            .json(&json!({ "refresh_token": "nonexistent_refresh_token_12345" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        srv.client
            .post(srv.url("/v1/auth/logout"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body("{not-valid-json")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let oversized_status = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("x".repeat(8 * 1024))
        .send()
        .await
        .unwrap()
        .status();
    assert!(
        oversized_status == StatusCode::PAYLOAD_TOO_LARGE
            || oversized_status == StatusCode::BAD_REQUEST,
        "unexpected oversized body status: {oversized_status}"
    );

    // Advance past refresh_token_ttl_secs (600s) -> expired refresh token rejected with 401.
    srv.clock.advance_secs(601);
    let expired_refresh = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .json(&json!({ "refresh_token": s4_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(expired_refresh.status(), StatusCode::UNAUTHORIZED);
    let expired_body: Value = expired_refresh.json().await.unwrap();
    assert_eq!(expired_body["error"]["code"], "SESSION_EXPIRED");

    // 6. Suspended/inactive account presenting a valid refresh token fails closed with 403.
    let (s6_status, s6) = srv.login("refresh_logout@veil.test", password).await;
    assert_eq!(s6_status, StatusCode::OK);
    let s6_refresh = s6["refresh_token"].as_str().unwrap().to_owned();
    let uid = UserId::new(user_id).unwrap();
    srv.store
        .set_account_status(&uid, AccountStatus::Suspended, srv.clock.now())
        .await
        .unwrap();
    let suspended_logout = srv
        .client
        .post(srv.url("/v1/auth/logout"))
        .json(&json!({ "refresh_token": s6_refresh }))
        .send()
        .await
        .unwrap();
    assert_eq!(suspended_logout.status(), StatusCode::FORBIDDEN);
    let suspended_body: Value = suspended_logout.json().await.unwrap();
    assert_eq!(suspended_body["error"]["code"], "ACCOUNT_SUSPENDED");
}

#[tokio::test]
async fn auth_endpoints_enforce_per_source_rate_limit_with_429_and_window_reset() {
    let srv = TestServer::spawn_with_config(|cfg| {
        cfg.auth_rate_limit_max_requests = 2;
        cfg.auth_rate_limit_window_secs = 60;
    })
    .await;

    // 1st request: register (201)
    srv.register_user("rl_user@veil.test", "RateLimitStrongPass!1")
        .await;
    // 2nd request: login (200)
    let (status, _) = srv
        .login("rl_user@veil.test", "RateLimitStrongPass!1")
        .await;
    assert_eq!(status, StatusCode::OK);

    // 3rd request within window: login -> 429 AUTH_RATE_LIMITED with Retry-After header.
    let resp = srv
        .client
        .post(srv.url("/v1/auth/login"))
        .json(&json!({
            "username": "rl_user@veil.test",
            "password": "RateLimitStrongPass!1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key("retry-after"));
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"]["code"], "AUTH_RATE_LIMITED");

    // Register is also rate-limited from the same source IP before Argon2id runs.
    let reg_limited = srv
        .client
        .post(srv.url("/v1/auth/register"))
        .json(&json!({
            "username": "rl_user_2@veil.test",
            "password": "RateLimitStrongPass!2"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // Unrelated route (/v1/health) stays completely responsive.
    let health = srv.client.get(srv.url("/v1/health")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Advance clock past window -> admitted again (both valid and unknown-user constant-work login).
    srv.clock.advance_secs(61);
    let (after_status, _) = srv
        .login("rl_user@veil.test", "RateLimitStrongPass!1")
        .await;
    assert_eq!(after_status, StatusCode::OK);
    let (unknown_status, unknown_body) = srv
        .login("does_not_exist@veil.test", "RateLimitStrongPass!1")
        .await;
    assert_eq!(unknown_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_body["error"]["code"], "INVALID_CREDENTIALS");
}

#[tokio::test]
async fn argon2_concurrency_saturation_returns_429_auth_busy_while_health_stays_responsive() {
    let srv = TestServer::spawn_with_config(|cfg| {
        // Use real OWASP 19 MiB Argon2id cost so concurrent requests overlap reliably on the single permit.
        cfg.argon2 = Argon2Config::default();
        cfg.argon2_max_concurrency = 1;
        cfg.argon2_max_queue_waiters = 0;
        cfg.argon2_queue_wait_ms = 0;
        cfg.auth_rate_limit_max_requests = 100;
    })
    .await;

    let mut tasks = Vec::new();
    for idx in 0..8usize {
        let client = srv.client.clone();
        let url = srv.url("/v1/auth/login");
        tasks.push(tokio::spawn(async move {
            let resp = client
                .post(url)
                .json(&json!({
                    "username": format!("unknown_flood_{idx}@veil.test"),
                    "password": "FloodStrongPassword!99"
                }))
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let has_retry_after = resp.headers().contains_key("retry-after");
            let body: Value = resp.json().await.unwrap();
            (status, has_retry_after, body)
        }));
    }

    let health = srv.client.get(srv.url("/v1/health")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let mut saw_401 = 0usize;
    let mut saw_429 = 0usize;
    for task in tasks {
        let (status, has_retry_after, body) = task.await.unwrap();
        match status {
            StatusCode::UNAUTHORIZED => {
                assert_eq!(body["error"]["code"], "INVALID_CREDENTIALS");
                saw_401 += 1;
            }
            StatusCode::TOO_MANY_REQUESTS => {
                assert!(has_retry_after);
                assert_eq!(body["error"]["code"], "AUTH_BUSY");
                saw_429 += 1;
            }
            other => panic!("unexpected status under Argon2 saturation: {other} ({body})"),
        }
    }
    assert!(saw_401 >= 1, "at least one admitted request must complete");
    assert!(
        saw_429 >= 1,
        "at least one saturated concurrent request must fail fast with 429 AUTH_BUSY"
    );
}

#[tokio::test]
async fn totp_first_enrollment_requires_current_password_and_binds_session_ttl_and_generation() {
    let srv = TestServer::spawn_with_config(|cfg| {
        cfg.totp_pending_enrollment_ttl_secs = 120;
    })
    .await;

    let pw = "TotpEnrollStrongPass!1";
    let reg = srv.register_user("totp_bind@veil.test", pw).await;
    let user_id = UserId::new(reg["user_id"].as_str().unwrap()).unwrap();

    let (_, s1) = srv.login("totp_bind@veil.test", pw).await;
    let access_1 = s1["access_token"].as_str().unwrap().to_owned();
    let (_, s2) = srv.login("totp_bind@veil.test", pw).await;
    let access_2 = s2["access_token"].as_str().unwrap().to_owned();

    // 1. Stolen bearer token without current_password body fails (400/415/422).
    let no_body = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access_1)
        .send()
        .await
        .unwrap();
    assert!(no_body.status().is_client_error());

    // 2. Wrong current_password fails with 401 INVALID_CREDENTIALS and creates NO pending record.
    let wrong_pw = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access_1)
        .json(&json!({ "current_password": "WrongPassword!999" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_pw.status(), StatusCode::UNAUTHORIZED);
    assert!(
        srv.store
            .find_totp_enrollment(&user_id)
            .await
            .unwrap()
            .is_none()
    );

    // 3. Valid current_password from session 1 initiates pending gen 1.
    let enroll_1: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access_1)
        .json(&json!({ "current_password": pw }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret_1 = enroll_1["secret_base32"].as_str().unwrap().to_owned();
    let code_1 = srv.generate_totp_code(&secret_1);
    assert_eq!(
        srv.store
            .find_totp_enrollment(&user_id)
            .await
            .unwrap()
            .unwrap()
            .enrollment_generation,
        1
    );

    // 4. Another session (session 2) CANNOT confirm session 1's pending enrollment (403).
    let cross_session = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access_2)
        .json(&json!({ "code": code_1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_session.status(), StatusCode::FORBIDDEN);
    let cross_err: Value = cross_session.json().await.unwrap();
    assert_eq!(
        cross_err["error"]["code"],
        "TOTP_ENROLLMENT_SESSION_MISMATCH"
    );

    // 5. Advancing clock past pending TTL rejects confirmation with 400 TOTP_ENROLLMENT_EXPIRED.
    srv.clock.advance_secs(121);
    let expired_code = srv.generate_totp_code(&secret_1);
    // Access TTL is 120s -> refresh session 1 (preserves session_id) then verify pending expiry.
    let refreshed: Value = srv
        .client
        .post(srv.url("/v1/auth/refresh"))
        .json(&json!({ "refresh_token": s1["refresh_token"].as_str().unwrap() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_1_refreshed = refreshed["access_token"].as_str().unwrap().to_owned();

    let expired_after_refresh = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access_1_refreshed)
        .json(&json!({ "code": expired_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(expired_after_refresh.status(), StatusCode::BAD_REQUEST);
    let exp_err: Value = expired_after_refresh.json().await.unwrap();
    assert_eq!(exp_err["error"]["code"], "TOTP_ENROLLMENT_EXPIRED");

    // 6. Re-enrolling from refreshed session 1 increments enrollment_generation (1 -> 2) and succeeds!
    let enroll_2: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access_1_refreshed)
        .json(&json!({ "current_password": pw }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret_2 = enroll_2["secret_base32"].as_str().unwrap().to_owned();
    assert_eq!(
        srv.store
            .find_totp_enrollment(&user_id)
            .await
            .unwrap()
            .unwrap()
            .enrollment_generation,
        2
    );

    let code_2 = srv.generate_totp_code(&secret_2);
    let confirm_2 = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access_1_refreshed)
        .json(&json!({ "code": code_2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm_2.status(), StatusCode::OK);
    let confirm_body: Value = confirm_2.json().await.unwrap();
    assert_eq!(confirm_body["totp_confirmed"], true);

    // 7. Re-enrolling after confirmation fails closed with 409 TOTP_ALREADY_ENROLLED.
    let re_enroll = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access_1_refreshed)
        .json(&json!({ "current_password": pw }))
        .send()
        .await
        .unwrap();
    assert_eq!(re_enroll.status(), StatusCode::CONFLICT);
    let re_err: Value = re_enroll.json().await.unwrap();
    assert_eq!(re_err["error"]["code"], "TOTP_ALREADY_ENROLLED");
}

#[tokio::test]
async fn password_rotation_requires_fresh_totp_step_up_when_mfa_enrolled_and_allows_unenrolled() {
    let srv = TestServer::spawn().await;
    let pw1 = "RotMfaPass_One!11";
    let pw2 = "RotMfaPass_Two!22";
    let pw3 = "RotMfaPass_Three!33";

    srv.register_user("rot_mfa@veil.test", pw1).await;
    let (_, login_1) = srv.login("rot_mfa@veil.test", pw1).await;
    let access_1 = login_1["access_token"].as_str().unwrap().to_owned();

    // 1. Unenrolled account rotates with current_password only (no X-Veil-Step-Up).
    let unenrolled_rot = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access_1)
        .json(&json!({ "current_password": pw1, "new_password": pw2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(unenrolled_rot.status(), StatusCode::OK);

    // Log in a second session to verify other sessions remain untouched when step-up fails.
    let (_, login_2) = srv.login("rot_mfa@veil.test", pw2).await;
    let access_2 = login_2["access_token"].as_str().unwrap().to_owned();

    // 2. Enroll and confirm TOTP MFA on session 1.
    let enroll: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access_1)
        .json(&json!({ "current_password": pw2 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = enroll["secret_base32"].as_str().unwrap().to_owned();
    let code = srv.generate_totp_code(&secret);
    let confirm: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access_1)
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let step_up_1 = confirm["step_up_token"].as_str().unwrap().to_owned();

    // 3. MFA-enrolled rotation WITHOUT X-Veil-Step-Up fails with 403 TOTP_STEP_UP_REQUIRED.
    let no_step_up = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access_1)
        .json(&json!({ "current_password": pw2, "new_password": pw3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_step_up.status(), StatusCode::FORBIDDEN);
    let err_body: Value = no_step_up.json().await.unwrap();
    assert_eq!(err_body["error"]["code"], "TOTP_STEP_UP_REQUIRED");

    // Password unchanged and session 2 still active!
    let me_2 = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&access_2)
        .send()
        .await
        .unwrap();
    assert_eq!(me_2.status(), StatusCode::OK);

    // 4. Step-up token from session 1 CANNOT authorize session 2's rotation (403 TOTP_STEP_UP_INVALID).
    let wrong_session_step_up = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access_2)
        .header(STEP_UP_HEADER, &step_up_1)
        .json(&json!({ "current_password": pw2, "new_password": pw3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_session_step_up.status(), StatusCode::FORBIDDEN);
    let wrong_body: Value = wrong_session_step_up.json().await.unwrap();
    assert_eq!(wrong_body["error"]["code"], "TOTP_STEP_UP_INVALID");

    // 5. Expired step-up fails with 403 TOTP_STEP_UP_EXPIRED.
    srv.clock.advance_secs(91);
    let expired_step_up = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access_1)
        .header(STEP_UP_HEADER, &step_up_1)
        .json(&json!({ "current_password": pw2, "new_password": pw3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(expired_step_up.status(), StatusCode::FORBIDDEN);
    let exp_body: Value = expired_step_up.json().await.unwrap();
    assert_eq!(exp_body["error"]["code"], "TOTP_STEP_UP_EXPIRED");

    // 6. Fresh TOTP verify + rotation with fresh X-Veil-Step-Up succeeds (200 OK) and revokes session 2.
    let fresh_code = srv.generate_totp_code(&secret);
    let verify: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/verify"))
        .bearer_auth(&access_1)
        .json(&json!({ "code": fresh_code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fresh_step_up = verify["step_up_token"].as_str().unwrap();

    let ok_rot = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access_1)
        .header(STEP_UP_HEADER, fresh_step_up)
        .json(&json!({ "current_password": pw2, "new_password": pw3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_rot.status(), StatusCode::OK);
    let rot_body: Value = ok_rot.json().await.unwrap();
    assert_eq!(rot_body["credentials_version"], 3);
    assert_eq!(rot_body["revoked_other_sessions"], 1);

    // Session 2 is now revoked, and pw3 logs in cleanly.
    let me_2_revoked = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&access_2)
        .send()
        .await
        .unwrap();
    assert_eq!(me_2_revoked.status(), StatusCode::UNAUTHORIZED);
    let (new_login_status, _) = srv.login("rot_mfa@veil.test", pw3).await;
    assert_eq!(new_login_status, StatusCode::OK);
}

#[tokio::test]
async fn per_user_active_and_retained_session_caps_evict_oldest_sessions_on_login() {
    let srv = TestServer::spawn_with_config(|cfg| {
        cfg.max_active_sessions_per_user = 2;
        cfg.max_retained_sessions_per_user = 3;
    })
    .await;

    let pw = "SessionCapStrongPass!1";
    srv.register_user("sess_cap_http@veil.test", pw).await;

    let mut tokens = Vec::new();
    for _ in 0..4 {
        srv.clock.advance_secs(5);
        let (status, body) = srv.login("sess_cap_http@veil.test", pw).await;
        assert_eq!(status, StatusCode::OK);
        tokens.push(body["access_token"].as_str().unwrap().to_owned());
    }

    // Session 0 was deleted (exceeded retained cap 3) -> 401 SESSION_INVALID.
    let r0 = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&tokens[0])
        .send()
        .await
        .unwrap();
    assert_eq!(r0.status(), StatusCode::UNAUTHORIZED);
    let b0: Value = r0.json().await.unwrap();
    assert_eq!(b0["error"]["code"], "SESSION_INVALID");

    // Session 1 was retained as revoked (exceeded active cap 2) -> 401 SESSION_REVOKED.
    let r1 = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(&tokens[1])
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);
    let b1: Value = r1.json().await.unwrap();
    assert_eq!(b1["error"]["code"], "SESSION_REVOKED");

    // Sessions 2 and 3 remain active -> 200 OK.
    for token in [&tokens[2], &tokens[3]] {
        let r = srv
            .client
            .get(srv.url("/v1/auth/me"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn concurrent_credential_rotation_and_login_enforce_atomic_credentials_version_guard() {
    let srv = TestServer::spawn_with_config(|cfg| {
        // Real 19 MiB Argon2id ensures concurrent requests genuinely overlap while holding
        // the same credentials_version snapshot before committing.
        cfg.argon2 = Argon2Config::default();
        cfg.argon2_max_concurrency = 4;
        cfg.auth_rate_limit_max_requests = 100;
    })
    .await;

    let pw1 = "RaceOriginStrongPass!1";
    let pw2 = "RaceWinnerAlphaPass!2";
    let pw3 = "RaceWinnerBetaPass!3";
    let pw4 = "RaceFinalStrongPass!4";

    srv.register_user("cred_race_http@veil.test", pw1).await;
    let (s1_status, s1_body) = srv.login("cred_race_http@veil.test", pw1).await;
    assert_eq!(s1_status, StatusCode::OK);
    let access_1 = s1_body["access_token"].as_str().unwrap().to_owned();

    let (s2_status, s2_body) = srv.login("cred_race_http@veil.test", pw1).await;
    assert_eq!(s2_status, StatusCode::OK);
    let access_2 = s2_body["access_token"].as_str().unwrap().to_owned();

    // 1. Fire two concurrent password rotations from separate sessions using pw1.
    let rot_a = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access_1)
        .json(&json!({ "current_password": pw1, "new_password": pw2 }))
        .send();
    let rot_b = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access_2)
        .json(&json!({ "current_password": pw1, "new_password": pw3 }))
        .send();

    let (resp_a, resp_b) = tokio::join!(rot_a, rot_b);
    let resp_a = resp_a.unwrap();
    let resp_b = resp_b.unwrap();
    let status_a = resp_a.status();
    let status_b = resp_b.status();
    let body_a: Value = resp_a.json().await.unwrap();
    let body_b: Value = resp_b.json().await.unwrap();

    // Exactly ONE rotation may succeed; the other MUST fail closed (never double-rotate).
    let (
        winning_access,
        losing_access,
        winning_pw,
        losing_pw,
        winning_body,
        losing_status,
        losing_body,
    ) = match (status_a, status_b) {
        (StatusCode::OK, other) => (
            access_1.as_str(),
            access_2.as_str(),
            pw2,
            pw3,
            body_a,
            other,
            body_b,
        ),
        (other, StatusCode::OK) => (
            access_2.as_str(),
            access_1.as_str(),
            pw3,
            pw2,
            body_b,
            other,
            body_a,
        ),
        _ => panic!(
            "expected exactly one rotation to succeed: A={status_a} ({body_a}), B={status_b} ({body_b})"
        ),
    };

    assert_eq!(winning_body["credentials_version"], 2);
    assert_eq!(winning_body["revoked_other_sessions"], 1);
    assert!(
        matches!(
            losing_status,
            StatusCode::CONFLICT | StatusCode::UNAUTHORIZED
        ),
        "losing concurrent rotation must fail closed with 409/401, got {losing_status} ({losing_body})"
    );
    if losing_status == StatusCode::CONFLICT {
        assert_eq!(losing_body["error"]["code"], "CREDENTIALS_CONFLICT");
    }

    // Losing session is revoked and losing password is invalid; winning password works.
    let losing_me = srv
        .client
        .get(srv.url("/v1/auth/me"))
        .bearer_auth(losing_access)
        .send()
        .await
        .unwrap();
    assert_eq!(losing_me.status(), StatusCode::UNAUTHORIZED);

    let (losing_login_status, _) = srv.login("cred_race_http@veil.test", losing_pw).await;
    assert_eq!(losing_login_status, StatusCode::UNAUTHORIZED);

    // 2. Race a login using `winning_pw` against a password rotation to `pw4`.
    let race_login = srv
        .client
        .post(srv.url("/v1/auth/login"))
        .json(&json!({ "username": "cred_race_http@veil.test", "password": winning_pw }))
        .send();
    let race_rotate = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(winning_access)
        .json(&json!({ "current_password": winning_pw, "new_password": pw4 }))
        .send();

    let (login_resp, rotate_resp) = tokio::join!(race_login, race_rotate);
    let login_resp = login_resp.unwrap();
    let rotate_resp = rotate_resp.unwrap();
    assert_eq!(rotate_resp.status(), StatusCode::OK);

    match login_resp.status() {
        StatusCode::UNAUTHORIZED => {
            // Rejected atomically by credentials_version guard after rotation committed.
            let body: Value = login_resp.json().await.unwrap();
            assert_eq!(body["error"]["code"], "INVALID_CREDENTIALS");
        }
        StatusCode::OK => {
            // Committed strictly BEFORE rotation -> rotation MUST have revoked it!
            let body: Value = login_resp.json().await.unwrap();
            let raced_token = body["access_token"].as_str().unwrap();
            let check_me = srv
                .client
                .get(srv.url("/v1/auth/me"))
                .bearer_auth(raced_token)
                .send()
                .await
                .unwrap();
            assert_eq!(
                check_me.status(),
                StatusCode::UNAUTHORIZED,
                "pre-rotation session must never survive credential rotation"
            );
        }
        other => panic!("unexpected login status during rotation race: {other}"),
    }

    // Only pw4 logs in after the race completes.
    let (old_status, _) = srv.login("cred_race_http@veil.test", winning_pw).await;
    assert_eq!(old_status, StatusCode::UNAUTHORIZED);
    let (final_status, _) = srv.login("cred_race_http@veil.test", pw4).await;
    assert_eq!(final_status, StatusCode::OK);
}

#[tokio::test]
async fn totp_enrollment_generation_race_never_overwrites_confirmed_factor_or_accepts_stale_seed() {
    let srv = TestServer::spawn_with_config(|cfg| {
        cfg.argon2 = Argon2Config::default();
        cfg.argon2_max_concurrency = 4;
        cfg.auth_rate_limit_max_requests = 100;
    })
    .await;

    let pw = "TotpGenRaceStrongPass!1";
    let reg = srv.register_user("totp_race@veil.test", pw).await;
    let user_id = UserId::new(reg["user_id"].as_str().unwrap()).unwrap();
    let (login_status, login_body) = srv.login("totp_race@veil.test", pw).await;
    assert_eq!(login_status, StatusCode::OK);
    let access = login_body["access_token"].as_str().unwrap().to_owned();

    // 1. Initiate gen 1, then re-initiate gen 2 -> gen 1's code MUST NOT confirm gen 2.
    let e1: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret_1 = e1["secret_base32"].as_str().unwrap().to_owned();
    let code_1 = srv.generate_totp_code(&secret_1);

    let e2: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret_2 = e2["secret_base32"].as_str().unwrap().to_owned();
    assert_ne!(secret_1, secret_2);

    let stale_confirm = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access)
        .json(&json!({ "code": code_1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_confirm.status(), StatusCode::UNAUTHORIZED);
    assert!(
        !srv.store
            .find_totp_enrollment(&user_id)
            .await
            .unwrap()
            .unwrap()
            .confirmed
    );

    // 2. Race confirming gen 2 against a concurrent re-enrollment (gen 3).
    // If confirm wins, re-enroll MUST fail with 409 TOTP_ALREADY_ENROLLED and confirmed seed stays intact.
    // If re-enroll wins, confirm MUST fail closed and account remains unconfirmed at gen 3.
    let code_2 = srv.generate_totp_code(&secret_2);
    let confirm_fut = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access)
        .json(&json!({ "code": code_2 }))
        .send();
    let reenroll_fut = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw }))
        .send();

    let (confirm_resp, reenroll_resp) = tokio::join!(confirm_fut, reenroll_fut);
    let confirm_resp = confirm_resp.unwrap();
    let reenroll_resp = reenroll_resp.unwrap();
    let confirm_status = confirm_resp.status();
    let reenroll_status = reenroll_resp.status();
    let confirm_body: Value = confirm_resp.json().await.unwrap();
    let reenroll_body: Value = reenroll_resp.json().await.unwrap();

    match (confirm_status, reenroll_status) {
        (StatusCode::OK, StatusCode::CONFLICT) => {
            assert_eq!(confirm_body["totp_confirmed"], true);
            assert_eq!(reenroll_body["error"]["code"], "TOTP_ALREADY_ENROLLED");
            let rec = srv
                .store
                .find_totp_enrollment(&user_id)
                .await
                .unwrap()
                .unwrap();
            assert!(rec.confirmed);
            assert_eq!(rec.enrollment_generation, 2);
        }
        (StatusCode::UNAUTHORIZED | StatusCode::CONFLICT, StatusCode::OK) => {
            let rec = srv
                .store
                .find_totp_enrollment(&user_id)
                .await
                .unwrap()
                .unwrap();
            assert!(!rec.confirmed);
            assert_eq!(rec.enrollment_generation, 3);
        }
        _ => panic!(
            "atomic TOTP confirm/enroll race invariant violated: confirm={confirm_status} ({confirm_body}), enroll={reenroll_status} ({reenroll_body})"
        ),
    }
}

#[tokio::test]
async fn totp_enroll_and_rotate_credentials_enforce_per_source_rate_limit_with_429() {
    let srv = TestServer::spawn_with_config(|cfg| {
        cfg.auth_rate_limit_max_requests = 3;
        cfg.auth_rate_limit_window_secs = 60;
    })
    .await;

    let pw1 = "AuthRlStrongPass!11";
    let pw2 = "AuthRlStrongPass!22";
    // Consumes 2 of 3 permits in the window: register + login.
    srv.register_user("auth_rl_mfa@veil.test", pw1).await;
    let (login_status, login_body) = srv.login("auth_rl_mfa@veil.test", pw1).await;
    assert_eq!(login_status, StatusCode::OK);
    let access = login_body["access_token"].as_str().unwrap().to_owned();

    // 3rd request in window: POST /v1/auth/totp/enroll succeeds (200 OK).
    let enroll_ok = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_ok.status(), StatusCode::OK);

    // 4th request in window: POST /v1/auth/totp/enroll -> 429 AUTH_RATE_LIMITED with Retry-After.
    let enroll_limited = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(enroll_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(enroll_limited.headers().contains_key("retry-after"));
    let enroll_err: Value = enroll_limited.json().await.unwrap();
    assert_eq!(enroll_err["error"]["code"], "AUTH_RATE_LIMITED");

    // Same source IP on POST /v1/auth/rotate-credentials -> 429 AUTH_RATE_LIMITED with Retry-After.
    let rot_limited = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw1, "new_password": pw2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(rot_limited.headers().contains_key("retry-after"));
    let rot_err: Value = rot_limited.json().await.unwrap();
    assert_eq!(rot_err["error"]["code"], "AUTH_RATE_LIMITED");

    // Advance past window -> rotate-credentials is admitted again, and exhausts the fresh window of 3.
    srv.clock.advance_secs(61);
    let rot_ok = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw1, "new_password": pw2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_ok.status(), StatusCode::OK);

    for _ in 0..2 {
        let wrong = srv
            .client
            .post(srv.url("/v1/auth/rotate-credentials"))
            .bearer_auth(&access)
            .json(&json!({ "current_password": "WrongPassword!999", "new_password": pw1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    }

    let rot_limited_2 = srv
        .client
        .post(srv.url("/v1/auth/rotate-credentials"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw2, "new_password": pw1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_limited_2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(rot_limited_2.headers().contains_key("retry-after"));
    let rot_err_2: Value = rot_limited_2.json().await.unwrap();
    assert_eq!(rot_err_2["error"]["code"], "AUTH_RATE_LIMITED");
}

#[tokio::test]
async fn totp_enroll_already_confirmed_returns_409_even_with_wrong_password_and_rotate_rejects_invalid_current_password_len()
 {
    let srv = TestServer::spawn_with_config(|cfg| {
        cfg.auth_rate_limit_max_requests = 100;
    })
    .await;

    let pw = "NoOracleStrongPass!11";
    let new_pw = "NoOracleStrongPass!22";
    srv.register_user("no_oracle@veil.test", pw).await;
    let (login_status, login_body) = srv.login("no_oracle@veil.test", pw).await;
    assert_eq!(login_status, StatusCode::OK);
    let access = login_body["access_token"].as_str().unwrap().to_owned();

    // 1. Rotate-credentials rejects empty and oversized (> 256 bytes) current_password with 401.
    for bad_current in [String::new(), "A".repeat(257)] {
        let resp = srv
            .client
            .post(srv.url("/v1/auth/rotate-credentials"))
            .bearer_auth(&access)
            .json(&json!({
                "current_password": bad_current,
                "new_password": new_pw,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "INVALID_CREDENTIALS");
    }

    // 2. Enroll and confirm TOTP MFA.
    let enroll: Value = srv
        .client
        .post(srv.url("/v1/auth/totp/enroll"))
        .bearer_auth(&access)
        .json(&json!({ "current_password": pw }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = enroll["secret_base32"].as_str().unwrap().to_owned();
    let code = srv.generate_totp_code(&secret);
    let confirm = srv
        .client
        .post(srv.url("/v1/auth/totp/confirm"))
        .bearer_auth(&access)
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm.status(), StatusCode::OK);

    // 3. Re-enrolling on an already-confirmed TOTP account returns 409 TOTP_ALREADY_ENROLLED
    //    even with a wrong, empty, or oversized current_password (eliminating the 401 vs 409 oracle).
    for probe_pw in [
        "WrongPassword!999".to_owned(),
        String::new(),
        "B".repeat(257),
    ] {
        let resp = srv
            .client
            .post(srv.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access)
            .json(&json!({ "current_password": probe_pw }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "TOTP_ALREADY_ENROLLED");
    }
}

#[tokio::test]
async fn ipv6_slash_64_rate_limiting_blocks_128_rotation_on_login() {
    let srv = TestServer::spawn_with_config(|cfg| {
        cfg.behind_tls_proxy = true;
        cfg.auth_rate_limit_max_requests = 2;
        cfg.auth_rate_limit_window_secs = 60;
    })
    .await;

    // Two failed logins from distinct /128 addresses inside the SAME /64 exhaust the bucket.
    for addr in ["2001:db8:abcd:0042::1", "2001:db8:abcd:0042::dead:beef"] {
        let resp = srv
            .client
            .post(srv.url("/v1/auth/login"))
            .header("x-forwarded-for", addr)
            .json(&json!({ "username": "nobody@veil.test", "password": "WrongPassword!11" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // A 3rd /128 inside the same /64 MUST be rejected with 429 AUTH_RATE_LIMITED.
    let limited = srv
        .client
        .post(srv.url("/v1/auth/login"))
        .header("x-forwarded-for", "2001:db8:abcd:0042:1234:5678:9abc:def0")
        .json(&json!({ "username": "nobody@veil.test", "password": "WrongPassword!11" }))
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let limited_body: Value = limited.json().await.unwrap();
    assert_eq!(limited_body["error"]["code"], "AUTH_RATE_LIMITED");

    // A different /64 subnet is still admitted cleanly.
    let other_subnet = srv
        .client
        .post(srv.url("/v1/auth/login"))
        .header("x-forwarded-for", "2001:db8:abcd:0043::1")
        .json(&json!({ "username": "nobody@veil.test", "password": "WrongPassword!11" }))
        .send()
        .await
        .unwrap();
    assert_eq!(other_subnet.status(), StatusCode::UNAUTHORIZED);
}
