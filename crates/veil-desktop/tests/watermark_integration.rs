//! End-to-end integration tests for dynamic watermarking (Issue #44; HLR §6, §7):
//! - `GET /v1/auth/me` authoritative `observed_client_ip` (peer `ConnectInfo`,
//!   trusted proxy `X-Real-IP` / rightmost `X-Forwarded-For`, spoofed leftmost rejection,
//!   and `None` when no peer/proxy IP exists) + `server_time_utc`
//! - Rust `WatermarkState::build_document_watermark_spec` assembling server-verified
//!   `WatermarkSpecDto` with monotonic `Instant` advancement anchored to server UTC clock
//!   (immune to local system wall-clock skew)
//! - `PurgeRegistry` hook invalidating cached watermark context on `lock_session` / `logout`
//!   and rejecting concurrent session swaps across `.await`
//! - Strict fail-closed behavior when `watermark_required == true` and server verification
//!   fails (transport outage or revoked token), vs. explicit `watermark_required == false`
//!   reporting when policy does not mandate watermarking.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use chrono::{TimeZone as _, Utc};
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore,
    VeilApiClient, run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    DesktopAppState, DesktopError, DesktopRuntimeConfig, GetDocumentWatermarkSpecRequest,
    LoginRequest, OpenDocumentSessionRequest, UNAVAILABLE_CLIENT_IP_LABEL, VerifyTotpRequest,
    WatermarkState,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-watermark-it-bootstrap-secret-2026";
const PLAINTEXT_SENTINEL: &[u8] = b"CONFIDENTIAL_WATERMARK_TEST_PAYLOAD_SENTINEL_DO_NOT_LEAK";

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

#[derive(Default)]
struct PathGateInner {
    paused_path: Option<String>,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}

#[derive(Clone, Default)]
struct PathGate {
    inner: Arc<Mutex<PathGateInner>>,
}

impl PathGate {
    fn arm(&self, path: &str) -> (Arc<Notify>, Arc<Notify>) {
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let mut guard = self.inner.lock().unwrap();
        guard.paused_path = Some(path.to_owned());
        guard.arrived = Arc::clone(&arrived);
        guard.release = Arc::clone(&release);
        (arrived, release)
    }

    async fn maybe_pause(&self, path: &str) {
        let handles = {
            let mut guard = self.inner.lock().unwrap();
            if guard.paused_path.as_deref() == Some(path) {
                guard.paused_path = None;
                Some((Arc::clone(&guard.arrived), Arc::clone(&guard.release)))
            } else {
                None
            }
        };
        if let Some((arrived, release)) = handles {
            arrived.notify_one();
            release.notified().await;
        }
    }
}

struct WatermarkTestHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    gate: PathGate,
    server_handle: tokio::task::JoinHandle<()>,
}

impl WatermarkTestHarness {
    async fn spawn(
        behind_tls_proxy: bool,
        with_connect_info: bool,
        initial_time: Option<chrono::DateTime<Utc>>,
    ) -> Self {
        let clock = Arc::new(TestClock::new(initial_time.unwrap_or_else(Utc::now)));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "6b".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x6b; 32]);
        config.using_dev_totp_key = false;
        config.behind_tls_proxy = behind_tls_proxy;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 10;
        config.totp_rate_limit_window_secs = 180;

        let state = AppState::with_stores(
            Arc::new(config),
            identity_store,
            policy_store,
            key_vault,
            audit_store,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();

        let gate = PathGate::default();
        let gate_for_mw = gate.clone();
        let router =
            build_router(state).layer(middleware::from_fn(move |req: Request, next: Next| {
                let gate = gate_for_mw.clone();
                async move {
                    let path = req.uri().path().to_owned();
                    let resp: Response = next.run(req).await;
                    gate.maybe_pause(&path).await;
                    resp
                }
            }));

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = if with_connect_info {
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await;
            })
        } else {
            tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            })
        };

        Self {
            server_url: format!("http://{addr}"),
            clock,
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            gate,
            server_handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server_url)
    }

    fn cli_clock(&self) -> CliClock {
        let clock = Arc::clone(&self.clock);
        Arc::new(move || clock.now())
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
            "watermark-it".to_owned(),
        )
        .unwrap();
        let unix_secs = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix_secs)
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Value {
        let mut argv = vec![
            "veil".to_owned(),
            "--json".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
            "--sync-root".to_owned(),
            self.sync_root.path().display().to_string(),
        ];
        argv.extend(subargs.iter().map(|s| (*s).to_owned()));

        let cli = Cli::parse_from(argv);
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        run_cli_with_io_and_clock(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            input,
            &mut stdout_buf,
            &mut stderr_buf,
        )
        .await
        .unwrap();
        serde_json::from_slice(&stdout_buf).unwrap()
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let email = "admin@veil.test";
        let password = "AdminBootstrapPassword!99";
        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({ "username": email, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let login: Value = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": email, "password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let access_token = login["access_token"].as_str().unwrap().to_owned();

        let enroll: Value = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access_token)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();
        let code = self.generate_totp_code(&totp_secret);

        let confirm: Value = self
            .http
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let step_up_token = confirm["step_up_token"].as_str().unwrap().to_owned();

        AdminActor {
            access_token,
            step_up_token,
            totp_secret,
        }
    }

    async fn refresh_admin_step_up(&self, admin: &mut AdminActor) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&admin.totp_secret);
        let step: Value = self
            .http
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&admin.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        step["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut admin.step_up_token);
    }

    async fn assign_role(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        user_id: &str,
        role: &str,
    ) {
        self.refresh_admin_step_up(admin).await;
        let resp = self
            .http
            .post(self.url(&format!("/v1/policies/{workspace_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({ "user_id": user_id, "role": role }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn add_watermark_policy_rule(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        access_mode: &str,
        watermark_required: bool,
        watermark_label: Option<&str>,
    ) {
        self.refresh_admin_step_up(admin).await;
        let mut caps = json!({
            "access_mode": access_mode,
            "watermark_required": watermark_required,
            "max_session_ttl_secs": 120
        });
        if let Some(label) = watermark_label {
            caps["watermark_label"] = json!(label);
        }
        let resp = self
            .http
            .post(self.url(&format!("/v1/policies/{workspace_id}/rules")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({
                "effect": "allow",
                "priority": 100,
                "condition": { "type": "always" },
                "capabilities": caps,
                "enabled": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn provision_user(
        &self,
        config_dir: &Path,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> (String, String) {
        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let reg = self
            .run_cli(
                config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await;
        let user_id = reg["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        let _ = self
            .run_cli(
                config_dir,
                &["login", "--email", email, "--password-stdin"],
                &mut login_in,
            )
            .await;

        let store = SessionStore::new(config_dir.to_path_buf());
        let sess = store.load_required().unwrap();
        let enroll: Value = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(sess.access_token.expose_secret())
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();
        drop(sess);

        let confirm_code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([confirm_code]);
        let _ = self
            .run_cli(
                config_dir,
                &["totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let _ = self
            .run_cli(
                config_dir,
                &[
                    "device",
                    "enroll",
                    "--device-id",
                    device_id,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut dev_in,
            )
            .await;

        (user_id, totp_secret)
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_workspace_and_upload_doc(
        &self,
        admin: &mut AdminActor,
        owner_cfg: &Path,
        owner_user_id: &str,
        owner_totp_secret: &str,
        owner_passphrase: &str,
        ws_name: &str,
        virtual_path: &str,
    ) -> (String, String) {
        self.advance_totp_window();
        let ws_code = self.generate_totp_code(owner_totp_secret);
        let mut create_input =
            ScriptedSecretInput::from_stdin_lines([ws_code, owner_passphrase.to_owned()]);
        let ws_out = self
            .run_cli(
                owner_cfg,
                &[
                    "workspace",
                    "create",
                    "--name",
                    ws_name,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut create_input,
            )
            .await;
        let ws_id = ws_out["workspace_id"].as_str().unwrap().to_owned();

        self.assign_role(admin, &ws_id, owner_user_id, "owner")
            .await;

        let local_file = self
            .work_dir
            .path()
            .join(format!("upload-{}.txt", uuid::Uuid::new_v4()));
        fs::write(&local_file, PLAINTEXT_SENTINEL).unwrap();

        self.advance_totp_window();
        let enc_code = self.generate_totp_code(owner_totp_secret);
        let mut enc_in =
            ScriptedSecretInput::from_stdin_lines([owner_passphrase.to_owned(), enc_code]);
        let uploaded = self
            .run_cli(
                owner_cfg,
                &[
                    "encrypt",
                    "--workspace-id",
                    &ws_id,
                    "--input",
                    local_file.to_str().unwrap(),
                    "--virtual-path",
                    virtual_path,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut enc_in,
            )
            .await;
        let resource_id = uploaded["resource_id"].as_str().unwrap().to_owned();
        (ws_id, resource_id)
    }

    fn desktop_state(&self, config_dir: &Path, clock: Option<CliClock>) -> DesktopAppState {
        DesktopAppState::with_clock(
            DesktopRuntimeConfig {
                server_url: self.server_url.clone(),
                nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                config_dir: config_dir.to_path_buf(),
                sync_root: Some(self.sync_root.path().to_path_buf()),
                storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                    sync_root: None,
                },
                sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
                pinned_capability_key_fingerprint: None,
                kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                require_blob_commitments: false,
            },
            clock.unwrap_or_else(|| self.cli_clock()),
        )
        .unwrap()
    }
}

fn assert_payload_has_no_secrets<T: Serialize>(payload: &T, forbidden_values: &[&str]) {
    let encoded = serde_json::to_string(payload).unwrap();
    for secret in forbidden_values {
        assert!(
            !secret.is_empty() && !encoded.contains(secret),
            "watermark DTO leaked secret value"
        );
    }
    for forbidden_key in [
        "\"access_token\"",
        "\"refresh_token\"",
        "\"step_up_token\"",
        "\"passphrase\"",
        "\"password\"",
        "\"private_key\"",
    ] {
        assert!(
            !encoded.contains(forbidden_key),
            "watermark DTO serialized forbidden key `{forbidden_key}`: {encoded}"
        );
    }
}

#[tokio::test]
async fn auth_me_reports_observed_client_ip_and_server_time_utc_with_spoof_resistance() {
    let fixed_server_time = Utc.with_ymd_and_hms(2026, 5, 10, 14, 22, 33).unwrap();

    // 1. Direct ConnectInfo mode (`behind_tls_proxy = false`): reports peer IP and
    //    ignores client-spoofed X-Forwarded-For / X-Real-IP headers.
    let direct = WatermarkTestHarness::spawn(false, true, Some(fixed_server_time)).await;
    let admin = direct.bootstrap_admin().await;

    let spoofed_resp: Value = direct
        .http
        .get(direct.url("/v1/auth/me"))
        .bearer_auth(&admin.access_token)
        .header("X-Real-IP", "203.0.113.88")
        .header("X-Forwarded-For", "198.51.100.99, 192.0.2.77")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(spoofed_resp["observed_client_ip"], "127.0.0.1");
    let parsed_server_time: chrono::DateTime<Utc> =
        serde_json::from_value(spoofed_resp["server_time_utc"].clone()).unwrap();
    assert_eq!(parsed_server_time, fixed_server_time);

    // Also verify `VeilApiClient::me` deserializes both new optional fields cleanly.
    let api = VeilApiClient::new(&direct.server_url).unwrap();
    let profile = api
        .me(&SecretText::new(admin.access_token.clone()))
        .await
        .unwrap();
    assert_eq!(profile.observed_client_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(profile.server_time_utc, Some(fixed_server_time));

    // 2. Trusted reverse proxy mode (`behind_tls_proxy = true`):
    //    prefers rightmost untrusted X-Forwarded-For hop (blocking spoofable X-Real-IP when
    //    X-Forwarded-For is present) and honors solo X-Real-IP only when X-Forwarded-For is absent.
    let proxied = WatermarkTestHarness::spawn(true, true, Some(fixed_server_time)).await;
    let proxy_admin = proxied.bootstrap_admin().await;

    let x_real_ip_spoof_resp: Value = proxied
        .http
        .get(proxied.url("/v1/auth/me"))
        .bearer_auth(&proxy_admin.access_token)
        .header("X-Real-IP", "203.0.113.42")
        .header("X-Forwarded-For", "198.51.100.1, 192.0.2.55")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(x_real_ip_spoof_resp["observed_client_ip"], "192.0.2.55");

    let solo_x_real_ip_resp: Value = proxied
        .http
        .get(proxied.url("/v1/auth/me"))
        .bearer_auth(&proxy_admin.access_token)
        .header("X-Real-IP", "203.0.113.42")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(solo_x_real_ip_resp["observed_client_ip"], "203.0.113.42");

    let xff_rightmost_resp: Value = proxied
        .http
        .get(proxied.url("/v1/auth/me"))
        .bearer_auth(&proxy_admin.access_token)
        .header("X-Forwarded-For", "198.51.100.1, 192.0.2.55")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(xff_rightmost_resp["observed_client_ip"], "192.0.2.55");

    // 3. No ConnectInfo and behind_tls_proxy = false -> observed_client_ip omitted (`None`),
    //    server_time_utc still populated.
    let no_ip = WatermarkTestHarness::spawn(false, false, Some(fixed_server_time)).await;
    let no_ip_admin = no_ip.bootstrap_admin().await;
    let no_ip_api = VeilApiClient::new(&no_ip.server_url).unwrap();
    let no_ip_profile = no_ip_api
        .me(&SecretText::new(no_ip_admin.access_token))
        .await
        .unwrap();
    assert_eq!(no_ip_profile.observed_client_ip, None);
    assert_eq!(no_ip_profile.server_time_utc, Some(fixed_server_time));
}

#[tokio::test]
async fn watermark_spec_server_verified_monotonic_clock_and_ip_fallback() {
    let fixed_server_time = Utc.with_ymd_and_hms(2026, 6, 15, 10, 30, 0).unwrap();
    let h = WatermarkTestHarness::spawn(false, true, Some(fixed_server_time)).await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-wm-cfg");
    let alice_email = "alice-wm@veil.test";
    let alice_password = "AliceWatermarkPassword!2026";
    let alice_passphrase = "AliceWatermarkKeystore!2026";
    let alice_device = "dev_alice_wm_01";

    let (alice_user_id, alice_totp_secret) = h
        .provision_user(
            &alice_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    let (ws_id, resource_id) = h
        .create_workspace_and_upload_doc(
            &mut admin,
            &alice_cfg,
            &alice_user_id,
            &alice_totp_secret,
            alice_passphrase,
            "Board Watermark Vault",
            "/board/q3-plan.pdf",
        )
        .await;

    // Enforce view-only + mandatory watermark with custom policy label via ABAC rule.
    h.add_watermark_policy_rule(
        &mut admin,
        &ws_id,
        "view_only",
        true,
        Some("CONFIDENTIAL-BOARD"),
    )
    .await;

    // Intentionally skew local desktop clock forward by +45 seconds relative to server clock
    // (within capability claim validity window, yet visibly distinct from server_time_utc)
    // to verify watermark timestamps anchor strictly to server_time_utc + Rust Instant.
    let server_clock = Arc::clone(&h.clock);
    let skewed_desktop_clock: CliClock =
        Arc::new(move || server_clock.now() + chrono::Duration::seconds(45));
    let desktop = Arc::new(h.desktop_state(&alice_cfg, Some(skewed_desktop_clock)));
    let watermark_state = Arc::new(WatermarkState::new());
    let _hook = watermark_state.register_purge_hook(&desktop.session_purge_registry());

    h.advance_totp_window();
    let login_totp = h.generate_totp_code(&alice_totp_secret);
    let session = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password.to_owned()),
            totp_code: Some(SecretText::new(login_totp)),
        })
        .await
        .unwrap();
    let session_id = session.session_id.unwrap();

    let doc = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: resource_id.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(doc.access_mode, CapabilityAccessMode::ViewOnly);
    assert!(doc.watermark_required);
    assert_eq!(doc.watermark_label.as_deref(), Some("CONFIDENTIAL-BOARD"));

    let expected_server_now = h.clock.now();
    let spec1 = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();

    assert_eq!(spec1.document_session_id, doc.document_session_id);
    assert_eq!(spec1.workspace_id, ws_id);
    assert_eq!(spec1.resource_id, resource_id);
    assert_eq!(spec1.access_mode, CapabilityAccessMode::ViewOnly);
    assert!(spec1.watermark_required);
    assert_eq!(spec1.watermark_label.as_deref(), Some("CONFIDENTIAL-BOARD"));
    assert_eq!(spec1.user_id, alice_user_id);
    assert_eq!(spec1.username, alice_email);
    assert_eq!(spec1.session_id, session_id);
    assert_eq!(spec1.observed_client_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(spec1.client_ip, "127.0.0.1");
    assert!(spec1.server_verified);
    assert_eq!(spec1.server_time_utc, expected_server_now);
    assert_eq!(
        spec1.server_time_utc_ms,
        expected_server_now.timestamp_millis()
    );
    assert_ne!(spec1.server_time_utc, desktop.now());

    assert_payload_has_no_secrets(
        &spec1,
        &[
            alice_password,
            alice_passphrase,
            std::str::from_utf8(PLAINTEXT_SENTINEL).unwrap(),
        ],
    );

    // Sleep briefly without advancing TestClock; cached baseline must advance monotonically
    // via Rust's `Instant::elapsed()` while still anchored to server UTC baseline.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let spec2 = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(spec2.server_verified);
    assert!(spec2.server_time_utc > spec1.server_time_utc);
    assert!(
        spec2.server_time_utc_ms >= spec1.server_time_utc_ms + 30,
        "expected monotonic Instant advancement: spec1={} spec2={}",
        spec1.server_time_utc_ms,
        spec2.server_time_utc_ms
    );

    // Safe Rust-side IP fallback when server reports `observed_client_ip == None`.
    let no_ip_h = WatermarkTestHarness::spawn(false, false, Some(fixed_server_time)).await;
    let mut no_ip_admin = no_ip_h.bootstrap_admin().await;
    let bob_cfg = no_ip_h.work_dir.path().join("bob-noip-cfg");
    let bob_email = "bob-noip@veil.test";
    let bob_pw = "BobNoIpPassword!2026";
    let bob_pass = "BobNoIpKeystore!2026";
    let bob_dev = "dev_bob_noip_01";
    let (bob_uid, bob_totp) = no_ip_h
        .provision_user(&bob_cfg, bob_email, bob_pw, bob_dev, bob_pass)
        .await;
    let (bob_ws, bob_res) = no_ip_h
        .create_workspace_and_upload_doc(
            &mut no_ip_admin,
            &bob_cfg,
            &bob_uid,
            &bob_totp,
            bob_pass,
            "No-IP Fallback Vault",
            "/docs/memo.txt",
        )
        .await;
    no_ip_h
        .add_watermark_policy_rule(
            &mut no_ip_admin,
            &bob_ws,
            "editable",
            true,
            Some("INTERNAL"),
        )
        .await;

    let bob_desktop = Arc::new(no_ip_h.desktop_state(&bob_cfg, None));
    let bob_watermark = Arc::new(WatermarkState::new());
    let _bob_hook = bob_watermark.register_purge_hook(&bob_desktop.session_purge_registry());

    no_ip_h.advance_totp_window();
    let bob_code = no_ip_h.generate_totp_code(&bob_totp);
    let _ = bob_desktop
        .login(LoginRequest {
            email: bob_email.to_owned(),
            password: SecretText::new(bob_pw.to_owned()),
            totp_code: Some(SecretText::new(bob_code)),
        })
        .await
        .unwrap();
    let bob_doc = bob_desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: bob_ws,
            resource_id: bob_res,
            device_id: Some(bob_dev.to_owned()),
            passphrase: Some(SecretText::new(bob_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let fallback_spec = bob_watermark
        .build_document_watermark_spec(
            &bob_desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: bob_doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(fallback_spec.server_verified);
    assert!(fallback_spec.watermark_required);
    assert_eq!(fallback_spec.observed_client_ip, None);
    assert_eq!(fallback_spec.client_ip, UNAVAILABLE_CLIENT_IP_LABEL);
    assert_eq!(fallback_spec.access_mode, CapabilityAccessMode::Editable);
}

#[tokio::test]
async fn watermark_session_purge_and_concurrent_session_swap_continuity() {
    let h = WatermarkTestHarness::spawn(false, true, None).await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-purge-cfg");
    let alice_email = "alice-purge@veil.test";
    let alice_pw = "AlicePurgePassword!2026";
    let alice_pass = "AlicePurgeKeystore!2026";
    let alice_dev = "dev_alice_purge_01";
    let (alice_uid, alice_totp) = h
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;

    let bob_cfg = h.work_dir.path().join("bob-swap-cfg");
    let bob_email = "bob-swap@veil.test";
    let bob_pw = "BobSwapPassword!2026";
    let bob_pass = "BobSwapKeystore!2026";
    let bob_dev = "dev_bob_swap_01";
    let (_bob_uid, bob_totp) = h
        .provision_user(&bob_cfg, bob_email, bob_pw, bob_dev, bob_pass)
        .await;

    let (ws_id, res_id) = h
        .create_workspace_and_upload_doc(
            &mut admin,
            &alice_cfg,
            &alice_uid,
            &alice_totp,
            alice_pass,
            "Purge Test Vault",
            "/secret.docx",
        )
        .await;
    h.add_watermark_policy_rule(&mut admin, &ws_id, "editable", true, Some("RESTRICTED"))
        .await;

    let desktop = Arc::new(h.desktop_state(&alice_cfg, None));
    let watermark_state = Arc::new(WatermarkState::new());
    let _hook = watermark_state.register_purge_hook(&desktop.session_purge_registry());

    // Login Alice & open document.
    h.advance_totp_window();
    let code1 = h.generate_totp_code(&alice_totp);
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw.to_owned()),
            totp_code: Some(SecretText::new(code1)),
        })
        .await
        .unwrap();
    let doc1 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let _ = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc1.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(watermark_state.has_cached_context());

    // 1. Locking session must immediately clear WatermarkState cache via PurgeRegistry hook
    //    and reject subsequent watermark requests.
    let _ = desktop.lock_session();
    assert!(!watermark_state.has_cached_context());
    let locked_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc1.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(locked_err, DesktopError::SessionLocked(_)));

    // 2. Re-login, fetch watermark spec, then logout -> cache cleared and requests rejected.
    h.advance_totp_window();
    let code2 = h.generate_totp_code(&alice_totp);
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw.to_owned()),
            totp_code: Some(SecretText::new(code2)),
        })
        .await
        .unwrap();
    let doc2 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc2.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(watermark_state.has_cached_context());

    let _ = desktop.logout().await.unwrap();
    assert!(!watermark_state.has_cached_context());
    let logged_out_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc2.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(logged_out_err, DesktopError::NotAuthenticated(_)));

    // 3. Concurrent session swap across `.await` on `/v1/auth/me` must reject the in-flight
    //    watermark fetch and never poison the cache with Alice's profile under Bob's session.
    h.advance_totp_window();
    let code3 = h.generate_totp_code(&alice_totp);
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw.to_owned()),
            totp_code: Some(SecretText::new(code3)),
        })
        .await
        .unwrap();
    let doc3 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_id,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let (arrived, release) = h.gate.arm("/v1/auth/me");
    let wm_task_state = Arc::clone(&desktop);
    let wm_task_cache = Arc::clone(&watermark_state);
    let in_flight = tokio::spawn(async move {
        wm_task_cache
            .build_document_watermark_spec(
                &wm_task_state,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: doc3.document_session_id,
                    force_refresh: true,
                },
            )
            .await
    });

    arrived.notified().await;

    // Swap active session to Bob while Alice's `/v1/auth/me` is paused in flight.
    h.advance_totp_window();
    let bob_code = h.generate_totp_code(&bob_totp);
    let _ = desktop
        .login(LoginRequest {
            email: bob_email.to_owned(),
            password: SecretText::new(bob_pw.to_owned()),
            totp_code: Some(SecretText::new(bob_code)),
        })
        .await
        .unwrap();

    release.notify_one();

    let swap_err = in_flight.await.unwrap().unwrap_err();
    assert!(
        matches!(swap_err, DesktopError::SessionLocked(_)),
        "expected SessionLocked after concurrent session swap, got: {swap_err:?}"
    );
    assert!(!watermark_state.has_cached_context());
}

#[tokio::test]
async fn watermark_fail_closed_when_required_and_explicit_optional_when_not_required() {
    let h = WatermarkTestHarness::spawn(false, true, None).await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-fc-cfg");
    let alice_email = "alice-fc@veil.test";
    let alice_pw = "AliceFailClosedPassword!2026";
    let alice_pass = "AliceFailClosedKeystore!2026";
    let alice_dev = "dev_alice_fc_01";
    let (alice_uid, alice_totp) = h
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;

    // Workspace 1: mandatory watermark (`watermark_required = true`).
    let (ws_req, res_req) = h
        .create_workspace_and_upload_doc(
            &mut admin,
            &alice_cfg,
            &alice_uid,
            &alice_totp,
            alice_pass,
            "Strict Watermark Vault",
            "/restricted.pdf",
        )
        .await;
    h.add_watermark_policy_rule(&mut admin, &ws_req, "view_only", true, Some("TOP-SECRET"))
        .await;

    // Workspace 2: watermark NOT required (`watermark_required = false`).
    let (ws_opt, res_opt) = h
        .create_workspace_and_upload_doc(
            &mut admin,
            &alice_cfg,
            &alice_uid,
            &alice_totp,
            alice_pass,
            "Standard Vault",
            "/notes.txt",
        )
        .await;

    let desktop = Arc::new(h.desktop_state(&alice_cfg, None));
    let watermark_state = Arc::new(WatermarkState::new());
    let _hook = watermark_state.register_purge_hook(&desktop.session_purge_registry());

    h.advance_totp_window();
    let code = h.generate_totp_code(&alice_totp);
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw.to_owned()),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    let doc_req = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_req,
            resource_id: res_req,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc_req.watermark_required);

    let doc_opt = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_opt,
            resource_id: res_opt,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(!doc_opt.watermark_required);

    // While server is reachable, optional watermark doc still reports `watermark_required: false`
    // alongside Rust/server-verified metadata.
    let opt_online = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_opt.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap();
    assert!(!opt_online.watermark_required);
    assert!(opt_online.server_verified);
    assert_eq!(opt_online.client_ip, "127.0.0.1");

    // Simulate server revocation of Alice's account/sessions via admin suspend endpoint so
    // `/v1/auth/me` fails with HTTP 401/403 while desktop still holds a local doc session.
    h.refresh_admin_step_up(&mut admin).await;
    let suspend_resp = h
        .http
        .post(h.url(&format!("/v1/admin/accounts/{alice_uid}/suspend")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(suspend_resp.status(), StatusCode::OK);

    // Required watermark MUST FAIL CLOSED when token/account is revoked.
    let revoked_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_req.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            revoked_err,
            DesktopError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "expected fail-closed server auth error when session revoked, got: {revoked_err:?}"
    );

    // Now terminate the server completely to simulate transport outage.
    h.server_handle.abort();
    let _ = h.server_handle.await;

    // Required watermark MUST FAIL CLOSED on server outage (never degraded/unverified).
    let outage_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_req.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(outage_err, DesktopError::Transport(_)),
        "expected fail-closed transport error when server unreachable, got: {outage_err:?}"
    );

    // Non-required watermark explicitly reports `watermark_required: false, server_verified: false`
    // while keeping verified Rust-side identity and explicit IP fallback label.
    let opt_offline = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_opt.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap();
    assert!(!opt_offline.watermark_required);
    assert!(!opt_offline.server_verified);
    assert_eq!(opt_offline.user_id, alice_uid);
    assert_eq!(opt_offline.username, alice_email);
    assert_eq!(opt_offline.client_ip, UNAVAILABLE_CLIENT_IP_LABEL);
    assert_eq!(opt_offline.observed_client_ip, None);
}

#[tokio::test]
async fn revocation_purges_watermark_cache_preventing_stale_cached_reuse() {
    let h = WatermarkTestHarness::spawn(false, true, None).await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-rev-cache-cfg");
    let alice_email = "alice-rev-cache@veil.test";
    let alice_pw = "AliceRevCachePassword!2026";
    let alice_pass = "AliceRevCacheKeystore!2026";
    let alice_dev = "dev_alice_rev_cache_01";
    let (alice_uid, alice_totp) = h
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;

    let (ws_id, res_id) = h
        .create_workspace_and_upload_doc(
            &mut admin,
            &alice_cfg,
            &alice_uid,
            &alice_totp,
            alice_pass,
            "Revocation Cache Vault",
            "/board/secret.pdf",
        )
        .await;
    h.add_watermark_policy_rule(&mut admin, &ws_id, "view_only", true, Some("STRICT-REV"))
        .await;

    let desktop = Arc::new(h.desktop_state(&alice_cfg, None));
    let watermark_state = Arc::new(WatermarkState::new());
    let _hook = watermark_state.register_purge_hook(&desktop.session_purge_registry());

    h.advance_totp_window();
    let code = h.generate_totp_code(&alice_totp);
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw.to_owned()),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    let doc = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_id,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    // Populate the 30-second per-session verified watermark cache.
    let initial = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(initial.server_verified);
    assert!(watermark_state.has_cached_context());

    // Admin suspends Alice so `/v1/auth/me` returns 401/403.
    h.refresh_admin_step_up(&mut admin).await;
    let suspend_resp = h
        .http
        .post(h.url(&format!("/v1/admin/accounts/{alice_uid}/suspend")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(suspend_resp.status(), StatusCode::OK);

    // Forced refresh fails closed AND purges WatermarkState cache immediately.
    let forced_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            forced_err,
            DesktopError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "expected 401/403 on forced refresh after suspension, got: {forced_err:?}"
    );
    assert!(
        !watermark_state.has_cached_context(),
        "401/403 must purge cached watermark context immediately"
    );

    // Immediate non-forced call MUST NOT serve stale `server_verified: true` from cache.
    let cached_path_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            cached_path_err,
            DesktopError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "expected immediate force_refresh=false to fail closed after revocation purge, got: {cached_path_err:?}"
    );
    assert!(!watermark_state.has_cached_context());
}

#[tokio::test]
async fn optional_watermark_fails_closed_on_revocation_but_allows_transport_outage_fallback() {
    let h = WatermarkTestHarness::spawn(false, true, None).await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-opt-rev-cfg");
    let alice_email = "alice-opt-rev@veil.test";
    let alice_pw = "AliceOptRevPassword!2026";
    let alice_pass = "AliceOptRevKeystore!2026";
    let alice_dev = "dev_alice_opt_rev_01";
    let (alice_uid, alice_totp) = h
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;

    let bob_cfg = h.work_dir.path().join("bob-opt-outage-cfg");
    let bob_email = "bob-opt-outage@veil.test";
    let bob_pw = "BobOptOutagePassword!2026";
    let bob_pass = "BobOptOutageKeystore!2026";
    let bob_dev = "dev_bob_opt_outage_01";
    let (bob_uid, bob_totp) = h
        .provision_user(&bob_cfg, bob_email, bob_pw, bob_dev, bob_pass)
        .await;

    // Workspaces with NO mandatory watermark rule (`watermark_required == false`).
    let (alice_ws, alice_res) = h
        .create_workspace_and_upload_doc(
            &mut admin,
            &alice_cfg,
            &alice_uid,
            &alice_totp,
            alice_pass,
            "Alice Optional Vault",
            "/notes.txt",
        )
        .await;
    let (bob_ws, bob_res) = h
        .create_workspace_and_upload_doc(
            &mut admin,
            &bob_cfg,
            &bob_uid,
            &bob_totp,
            bob_pass,
            "Bob Optional Vault",
            "/draft.txt",
        )
        .await;

    let alice_desktop = Arc::new(h.desktop_state(&alice_cfg, None));
    let alice_watermark = Arc::new(WatermarkState::new());
    let _alice_hook = alice_watermark.register_purge_hook(&alice_desktop.session_purge_registry());

    h.advance_totp_window();
    let alice_code = h.generate_totp_code(&alice_totp);
    let _ = alice_desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw.to_owned()),
            totp_code: Some(SecretText::new(alice_code)),
        })
        .await
        .unwrap();
    let alice_doc = alice_desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: alice_ws,
            resource_id: alice_res,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(!alice_doc.watermark_required);

    let bob_desktop = Arc::new(h.desktop_state(&bob_cfg, None));
    let bob_watermark = Arc::new(WatermarkState::new());
    let _bob_hook = bob_watermark.register_purge_hook(&bob_desktop.session_purge_registry());

    h.advance_totp_window();
    let bob_code = h.generate_totp_code(&bob_totp);
    let _ = bob_desktop
        .login(LoginRequest {
            email: bob_email.to_owned(),
            password: SecretText::new(bob_pw.to_owned()),
            totp_code: Some(SecretText::new(bob_code)),
        })
        .await
        .unwrap();
    let bob_doc = bob_desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: bob_ws,
            resource_id: bob_res,
            device_id: Some(bob_dev.to_owned()),
            passphrase: Some(SecretText::new(bob_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(!bob_doc.watermark_required);

    // Populate Alice's cache first.
    let alice_online = alice_watermark
        .build_document_watermark_spec(
            &alice_desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: alice_doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(alice_online.server_verified);
    assert!(alice_watermark.has_cached_context());

    // Suspend Alice's account; optional watermark MUST STILL fail closed on 401/403 and purge cache.
    h.refresh_admin_step_up(&mut admin).await;
    let suspend_resp = h
        .http
        .post(h.url(&format!("/v1/admin/accounts/{alice_uid}/suspend")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(suspend_resp.status(), StatusCode::OK);

    let alice_revoked = alice_watermark
        .build_document_watermark_spec(
            &alice_desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: alice_doc.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            alice_revoked,
            DesktopError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "optional watermark MUST fail closed on 401/403 revocation, got: {alice_revoked:?}"
    );
    assert!(!alice_watermark.has_cached_context());

    let alice_revoked_cached = alice_watermark
        .build_document_watermark_spec(
            &alice_desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: alice_doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        alice_revoked_cached,
        DesktopError::Server {
            status: 401 | 403,
            ..
        }
    ));

    // Shut down server to simulate transient transport outage; Bob's optional watermark
    // still explicitly degrades to `server_verified: false` (never revoked).
    h.server_handle.abort();
    let _ = h.server_handle.await;

    let bob_offline = bob_watermark
        .build_document_watermark_spec(
            &bob_desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: bob_doc.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap();
    assert!(!bob_offline.watermark_required);
    assert!(!bob_offline.server_verified);
    assert_eq!(bob_offline.client_ip, UNAVAILABLE_CLIENT_IP_LABEL);
    assert_eq!(bob_offline.observed_client_ip, None);
}

#[tokio::test]
async fn watermark_rejects_expired_capability_claim_and_evicts_expired_session_cache() {
    let fixed_start = Utc.with_ymd_and_hms(2026, 7, 1, 12, 0, 0).unwrap();
    let h = WatermarkTestHarness::spawn(false, true, Some(fixed_start)).await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-exp-cfg");
    let alice_email = "alice-exp@veil.test";
    let alice_pw = "AliceExpPassword!2026";
    let alice_pass = "AliceExpKeystore!2026";
    let alice_dev = "dev_alice_exp_01";
    let (alice_uid, alice_totp) = h
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;

    let (ws_id, res_id) = h
        .create_workspace_and_upload_doc(
            &mut admin,
            &alice_cfg,
            &alice_uid,
            &alice_totp,
            alice_pass,
            "Expiry Enforcement Vault",
            "/contracts/nda.pdf",
        )
        .await;
    h.add_watermark_policy_rule(&mut admin, &ws_id, "view_only", true, Some("EXPIRY-TEST"))
        .await;

    let desktop = Arc::new(h.desktop_state(&alice_cfg, None));
    let watermark_state = Arc::new(WatermarkState::new());
    let _hook = watermark_state.register_purge_hook(&desktop.session_purge_registry());

    h.advance_totp_window();
    let code = h.generate_totp_code(&alice_totp);
    let login_time = h.clock.now();
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw.to_owned()),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    // Open doc_a with a 120s capability claim TTL.
    let doc_a = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let initial_a = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_a.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(initial_a.server_verified);

    // Advance TestClock past doc_a.claim_expires_at (+125s > 120s TTL), while access token (3600s) is valid.
    h.clock.advance_secs(125);

    // 1. Fresh path (`force_refresh: true`) MUST reject expired capability claim.
    let fresh_expired_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_a.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(fresh_expired_err, DesktopError::CapabilityDenied(_)),
        "expected CapabilityDenied on fresh path after claim expiry, got: {fresh_expired_err:?}"
    );

    // 2. Open doc_b at T+125s and populate session cache with server_time_utc = T+125s.
    let doc_b = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let spec_b = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_b.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap();
    assert!(spec_b.server_verified);
    assert!(watermark_state.has_cached_context());

    // Cached path (`force_refresh: false`) for expired doc_a MUST also reject with CapabilityDenied.
    let cached_expired_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_a.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            cached_expired_err,
            DesktopError::CapabilityDenied(_) | DesktopError::DocumentSessionNotFound(_)
        ),
        "expected CapabilityDenied or DocumentSessionNotFound on cached path after claim expiry purge, got: {cached_expired_err:?}"
    );

    // Non-expired doc_b still succeeds cleanly from cache.
    let spec_b_cached = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_b.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(spec_b_cached.server_verified);

    // 3. Cached session `expires_at` eviction before 30s `cache_ttl`:
    //    Advance TestClock to 1 second before Alice's access token expires (3600s from login).
    let session_expires_at = login_time + chrono::Duration::seconds(3600);
    let secs_until_almost_expired = (session_expires_at - h.clock.now()).num_seconds() - 1;
    assert!(secs_until_almost_expired > 0);
    h.clock.advance_secs(secs_until_almost_expired);

    // Refresh TOTP step-up assertion before opening doc_c (step-up TTL is 300s).
    let fresh_totp = h.generate_totp_code(&alice_totp);
    let _ = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(fresh_totp),
        })
        .await
        .unwrap();

    let doc_c = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_id,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    // Populate cache when access token has exactly 1 second left (while cache_ttl is 30s).
    let spec_c = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_c.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap();
    assert!(spec_c.server_verified);
    assert!(watermark_state.has_cached_context());

    // Sleep 1.1s (monotonic Instant advances past cached session_expires_at, far below 30s cache_ttl)
    // and advance server clock past access_expires_at so fallback `/v1/auth/me` also returns 401.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    h.clock.advance_secs(2);

    let session_expired_err = watermark_state
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_c.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            session_expired_err,
            DesktopError::SessionLocked(_)
                | DesktopError::Server {
                    status: 401 | 403,
                    ..
                }
        ),
        "expected cached context to evict past profile.expires_at and fail with SessionLocked or 401/403, got: {session_expired_err:?}"
    );
    assert!(
        !watermark_state.has_cached_context(),
        "expired session cache entry must be evicted and purged"
    );
}
