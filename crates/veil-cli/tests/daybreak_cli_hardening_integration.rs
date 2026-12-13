//! Integration tests for Daybreak Item 162.1c (retaining staged ciphertext on ambiguous
//! server commit outcomes) and Item 162.1d (escaping ANSI/control/BiDi characters in human
//! CLI output while preserving `--json` output).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse as _, Response};
use chrono::Utc;
use clap::Parser as _;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{Cli, CliClock, CliError, ScriptedSecretInput, run_cli_with_io_and_clock};
use veil_crypto::KdfParams;
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, SecretBytes32, SecretString,
    ServerConfig, TestClock, build_router,
};

struct ProxyState {
    upstream: String,
    http: reqwest::Client,
    rotate_override_status: Arc<AtomicU16>,
}

async fn proxy_handler(State(state): State<Arc<ProxyState>>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());

    if method == axum::http::Method::POST && uri.path() == "/v1/keys/rotate" {
        let override_code = state.rotate_override_status.load(Ordering::SeqCst);
        if override_code != 0 {
            let status =
                StatusCode::from_u16(override_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let body = if override_code == 409 {
                json!({
                    "error": {
                        "code": "KEY_VERSION_CONFLICT",
                        "message": "deterministic conflict rejection"
                    }
                })
                .to_string()
            } else {
                json!({
                    "error": {
                        "code": "UPSTREAM_BAD_GATEWAY",
                        "message": "ambiguous upstream error"
                    }
                })
                .to_string()
            };
            return (status, [("content-type", "application/json")], body).into_response();
        }
    }

    let headers = req.headers().clone();
    let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap_or_default();

    let mut out_req = state.http.request(
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
        format!("{}{}", state.upstream, path_and_query),
    );
    for (name, val) in &headers {
        if name != axum::http::header::HOST {
            out_req = out_req.header(name.as_str(), val.as_bytes());
        }
    }
    let upstream_resp = out_req.body(body_bytes.to_vec()).send().await.unwrap();
    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
    let mut builder = Response::builder().status(status);
    for (name, val) in &resp_headers {
        if let Ok(v) = axum::http::HeaderValue::from_bytes(val.as_bytes()) {
            builder = builder.header(name.as_str(), v);
        }
    }
    builder.body(Body::from(resp_bytes)).unwrap()
}

fn totp_now(secret_b32: &str, now_secs: u64) -> String {
    let secret = Secret::Encoded(secret_b32.to_owned())
        .to_bytes()
        .expect("valid base32 secret");
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        Some("Veil".to_owned()),
        "test".to_owned(),
    )
    .expect("valid totp");
    totp.generate(now_secs)
}

async fn run_cmd(
    server_url: &str,
    config_dir: &Path,
    sync_root: &Path,
    json_mode: bool,
    args: &[&str],
    inputs: Vec<&str>,
    clock: CliClock,
) -> Result<String, CliError> {
    let mut full_cmd: Vec<String> = vec![
        "veil".to_owned(),
        "--server-url".to_owned(),
        server_url.to_owned(),
        "--config-dir".to_owned(),
        config_dir.display().to_string(),
        "--sync-root".to_owned(),
        sync_root.display().to_string(),
    ];
    if json_mode {
        full_cmd.push("--json".to_owned());
    }
    full_cmd.extend(args.iter().map(|s| (*s).to_owned()));

    let cli = Cli::try_parse_from(full_cmd).expect("valid CLI arguments");
    let mut scripted = ScriptedSecretInput::new(false, inputs, Vec::<&str>::new());
    let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    run_cli_with_io_and_clock(
        cli,
        fast_kdf,
        clock,
        &mut scripted,
        &mut stdout,
        &mut stderr,
    )
    .await?;
    Ok(String::from_utf8(stdout).expect("utf8 stdout"))
}

#[tokio::test]
async fn cli_update_retains_staged_blob_on_ambiguous_502_deletes_on_409_and_escapes_ansi_bidi() {
    let test_clock = Arc::new(TestClock::new(Utc::now()));
    let mut config = ServerConfig::from_lookup(|key| match key {
        "VEIL_TOTP_ENCRYPTION_KEY" => Some("42".repeat(32)),
        _ => None,
    })
    .unwrap();
    config.argon2 = Argon2Config::fast_for_tests();
    config.totp_encryption_key = SecretBytes32::new([0x42u8; 32]);
    config.using_dev_totp_key = false;
    config.admin_bootstrap_token = Some(SecretString::new("bootstrap-test-only".to_owned()));
    config.access_token_ttl_secs = 3600;
    config.refresh_token_ttl_secs = 7200;
    config.step_up_ttl_secs = 300;
    config.capability_claim_ttl_secs = 120;
    config.totp_max_attempts = 10;
    config.totp_rate_limit_window_secs = 180;

    let app_state = AppState::with_stores(
        Arc::new(config),
        Arc::new(InMemoryIdentityStore::new()),
        Arc::new(InMemoryPolicyStore::new()),
        Arc::new(InMemoryKeyVaultStore::new()),
        Arc::new(InMemoryAuditStore::new()),
        Arc::clone(&test_clock) as Arc<dyn veil_server::Clock>,
    )
    .expect("valid app state");

    let backend_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let _ = axum::serve(backend_listener, build_router(app_state)).await;
    });

    let rotate_override_status = Arc::new(AtomicU16::new(0));
    let proxy_state = Arc::new(ProxyState {
        upstream: format!("http://{backend_addr}"),
        http: reqwest::Client::new(),
        rotate_override_status: Arc::clone(&rotate_override_status),
    });
    let proxy_router = Router::new()
        .fallback(proxy_handler)
        .with_state(proxy_state);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let server_url = format!("http://{proxy_addr}");
    let tmp = TempDir::new().unwrap();
    let config_dir = tmp.path().join("cfg");
    let sync_root = tmp.path().join("sync");
    fs::create_dir_all(&sync_root).unwrap();

    let clock_clone = Arc::clone(&test_clock);
    let cli_clock: CliClock = Arc::new(move || clock_clone.now());
    let now_secs = u64::try_from(test_clock.now().timestamp()).unwrap();

    // 1. Bootstrap Alice as admin, login, enroll TOTP + device, create workspace.
    let boot_resp = reqwest::Client::new()
        .post(format!("{server_url}/v1/admin/bootstrap"))
        .header(BOOTSTRAP_TOKEN_HEADER, "bootstrap-test-only")
        .json(&json!({
            "username": "alice@veil.test",
            "password": "CorrectHorseBatteryStaple!2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(boot_resp.status(), reqwest::StatusCode::CREATED);

    let _ = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &["login", "--email", "alice@veil.test", "--password-stdin"],
        vec!["CorrectHorseBatteryStaple!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();

    let totp_out = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &["totp", "enroll", "--password-stdin"],
        vec!["CorrectHorseBatteryStaple!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    let totp_json: Value = serde_json::from_str(&totp_out).unwrap();
    let totp_secret = totp_json["secret_base32"].as_str().unwrap().to_owned();
    let code = totp_now(&totp_secret, now_secs);

    let _ = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &["totp", "confirm", "--totp-stdin"],
        vec![code.as_str()],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();

    let _ = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "device",
            "enroll",
            "--device-id",
            "dev_alice_01",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();

    let ws_out = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "workspace",
            "create",
            "--name",
            "ANSI\x1b[31mWorkspace",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    let ws_json: Value = serde_json::from_str(&ws_out).unwrap();
    let workspace_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    let workspace_dir = PathBuf::from(ws_json["workspace_dir"].as_str().unwrap());

    // 2. Encrypt a document whose virtual_path embeds ANSI CSI and BiDi RLO characters.
    let v1_file = tmp.path().join("v1.txt");
    fs::write(&v1_file, b"hello version 1").unwrap();
    let hostile_vpath = "/Docs/\x1b[31mevil\u{202e}fdp.txt";

    let enc_out = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "encrypt",
            "--workspace-id",
            &workspace_id,
            "--input",
            v1_file.to_str().unwrap(),
            "--virtual-path",
            hostile_vpath,
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    let enc_json: Value = serde_json::from_str(&enc_out).unwrap();
    let resource_id = enc_json["resource_id"].as_str().unwrap().to_owned();

    // 3. Item 162.1d proof: `veil list` & `veil open` escape ANSI/BiDi in human output
    //    while preserving exact unescaped strings in `--json` output.
    let list_human = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        false,
        &[
            "list",
            "--workspace-id",
            &workspace_id,
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    assert!(!list_human.contains('\x1b'));
    assert!(!list_human.contains('\u{202e}'));
    assert!(list_human.contains("\\x1b[31mevil\\u{202e}fdp.txt"));
    assert!(list_human.contains("ANSI\\x1b[31mWorkspace"));

    let list_json_str = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "list",
            "--workspace-id",
            &workspace_id,
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    let list_json: Value = serde_json::from_str(&list_json_str).unwrap();
    assert_eq!(list_json["entries"][0]["virtual_path"], hostile_vpath);

    let open_human = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        false,
        &[
            "open",
            "--workspace-id",
            &workspace_id,
            "--resource-id",
            &resource_id,
            "--inspect-only",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    assert!(!open_human.contains('\x1b'));
    assert!(!open_human.contains('\u{202e}'));
    assert!(open_human.contains("\\x1b[31mevil\\u{202e}fdp.txt"));

    // Count blobs in workspace_dir before update tests (manifest + v1 doc = 2).
    let count_blobs = |dir: &Path| -> usize {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("blob_"))
            .count()
    };
    assert_eq!(count_blobs(&workspace_dir), 2);

    let v2_file = tmp.path().join("v2.txt");
    fs::write(&v2_file, b"hello version 2").unwrap();
    test_clock.advance_secs(5);

    // 4. Item 162.1c proof (ambiguous 502): staged new ciphertext blob MUST be retained!
    rotate_override_status.store(502, Ordering::SeqCst);
    let err_502 = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "update",
            "--workspace-id",
            &workspace_id,
            "--resource-id",
            &resource_id,
            "--input",
            v2_file.to_str().unwrap(),
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err_502.http_status(),
        Some(502),
        "unexpected err_502: {err_502:?}"
    );
    assert_eq!(
        count_blobs(&workspace_dir),
        3,
        "staged ciphertext blob must be retained on ambiguous 502 server response"
    );

    // 5. Item 162.1c proof (definitive 409): staged new ciphertext blob MUST be deleted!
    rotate_override_status.store(409, Ordering::SeqCst);
    let err_409 = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "update",
            "--workspace-id",
            &workspace_id,
            "--resource-id",
            &resource_id,
            "--input",
            v2_file.to_str().unwrap(),
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err_409.http_status(),
        Some(409),
        "unexpected err_409: {err_409:?}"
    );
    assert_eq!(
        count_blobs(&workspace_dir),
        3,
        "staged ciphertext blob from definitive 409 rejection must be cleaned up (still 3 blobs, not 4)"
    );

    proxy_task.abort();
    backend_task.abort();
}

#[tokio::test]
async fn cli_workspace_status_and_device_revoke_escape_ansi_bidi_and_block_shell_injection() {
    use std::sync::atomic::AtomicBool;

    struct HostileRewriteProxy {
        upstream: String,
        http: reqwest::Client,
        rewrite_retrieve: Arc<AtomicBool>,
        rewrite_revoke: Arc<AtomicBool>,
    }

    async fn rewrite_handler(
        State(state): State<Arc<HostileRewriteProxy>>,
        req: Request<Body>,
    ) -> Response {
        let method = req.method().clone();
        let uri = req.uri().clone();
        let path_and_query = uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
        let headers = req.headers().clone();
        let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap_or_default();

        let mut out_req = state.http.request(
            reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
            format!("{}{}", state.upstream, path_and_query),
        );
        for (name, val) in &headers {
            if name != axum::http::header::HOST {
                out_req = out_req.header(name.as_str(), val.as_bytes());
            }
        }
        let upstream_resp = out_req.body(body_bytes.to_vec()).send().await.unwrap();
        let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
        let resp_headers = upstream_resp.headers().clone();
        let mut resp_bytes = upstream_resp.bytes().await.unwrap_or_default().to_vec();

        if status.is_success() {
            if method == axum::http::Method::POST
                && uri.path() == "/v1/keys/envelopes/retrieve"
                && state.rewrite_retrieve.load(Ordering::SeqCst)
                && let Ok(mut parsed) = serde_json::from_slice::<Value>(&resp_bytes)
                && let Some(obj) = parsed.as_object_mut()
            {
                obj.insert("wkek_epoch_status".to_owned(), json!("stale"));
                obj.insert(
                    "wkek_stale_reason".to_owned(),
                    json!("DEVICE_REVOKED\x1b[31m\u{202e}spoof"),
                );
                obj.insert("wkek_stale_since".to_owned(), json!("2026-12-13T13:50:00Z"));
                resp_bytes = serde_json::to_vec(&parsed).unwrap();
            } else if method == axum::http::Method::POST
                && uri.path().starts_with("/v1/devices/")
                && uri.path().ends_with("/revoke")
                && state.rewrite_revoke.load(Ordering::SeqCst)
                && let Ok(mut parsed) = serde_json::from_slice::<Value>(&resp_bytes)
                && let Some(obj) = parsed.as_object_mut()
            {
                obj.insert(
                    "affected_stale_workspace_ids".to_owned(),
                    json!([
                        "ws_valid_1",
                        "ws_evil; rm -rf /",
                        "ws_ansi\x1b[31m\u{202e}x",
                        "--remove-member",
                        "-h"
                    ]),
                );
                resp_bytes = serde_json::to_vec(&parsed).unwrap();
            }
        }

        let mut builder = Response::builder().status(status);
        for (name, val) in &resp_headers {
            if name != axum::http::header::CONTENT_LENGTH
                && let Ok(v) = axum::http::HeaderValue::from_bytes(val.as_bytes())
            {
                builder = builder.header(name.as_str(), v);
            }
        }
        builder.body(Body::from(resp_bytes)).unwrap()
    }

    let test_clock = Arc::new(TestClock::new(Utc::now()));
    let mut config = ServerConfig::from_lookup(|key| match key {
        "VEIL_TOTP_ENCRYPTION_KEY" => Some("43".repeat(32)),
        _ => None,
    })
    .unwrap();
    config.argon2 = Argon2Config::fast_for_tests();
    config.totp_encryption_key = SecretBytes32::new([0x43u8; 32]);
    config.using_dev_totp_key = false;
    config.admin_bootstrap_token = Some(SecretString::new("bootstrap-test-only".to_owned()));
    config.access_token_ttl_secs = 3600;
    config.refresh_token_ttl_secs = 7200;
    config.step_up_ttl_secs = 300;
    config.capability_claim_ttl_secs = 120;
    config.totp_max_attempts = 10;
    config.totp_rate_limit_window_secs = 180;

    let app_state = AppState::with_stores(
        Arc::new(config),
        Arc::new(InMemoryIdentityStore::new()),
        Arc::new(InMemoryPolicyStore::new()),
        Arc::new(InMemoryKeyVaultStore::new()),
        Arc::new(InMemoryAuditStore::new()),
        Arc::clone(&test_clock) as Arc<dyn veil_server::Clock>,
    )
    .expect("valid app state");

    let backend_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let _ = axum::serve(backend_listener, build_router(app_state)).await;
    });

    let rewrite_retrieve = Arc::new(AtomicBool::new(false));
    let rewrite_revoke = Arc::new(AtomicBool::new(false));
    let proxy_state = Arc::new(HostileRewriteProxy {
        upstream: format!("http://{backend_addr}"),
        http: reqwest::Client::new(),
        rewrite_retrieve: Arc::clone(&rewrite_retrieve),
        rewrite_revoke: Arc::clone(&rewrite_revoke),
    });
    let proxy_router = Router::new()
        .fallback(rewrite_handler)
        .with_state(proxy_state);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let server_url = format!("http://{proxy_addr}");
    let tmp = TempDir::new().unwrap();
    let config_dir = tmp.path().join("cfg");
    let sync_root = tmp.path().join("sync");
    fs::create_dir_all(&sync_root).unwrap();

    let clock_clone = Arc::clone(&test_clock);
    let cli_clock: CliClock = Arc::new(move || clock_clone.now());
    let now_secs = u64::try_from(test_clock.now().timestamp()).unwrap();

    let boot_resp = reqwest::Client::new()
        .post(format!("{server_url}/v1/admin/bootstrap"))
        .header(BOOTSTRAP_TOKEN_HEADER, "bootstrap-test-only")
        .json(&json!({
            "username": "s183_hardening@veil.test",
            "password": "CorrectHorseBatteryStaple!2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(boot_resp.status(), reqwest::StatusCode::CREATED);

    let _ = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "login",
            "--email",
            "s183_hardening@veil.test",
            "--password-stdin",
        ],
        vec!["CorrectHorseBatteryStaple!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();

    let totp_out = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &["totp", "enroll", "--password-stdin"],
        vec!["CorrectHorseBatteryStaple!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    let totp_secret = serde_json::from_str::<Value>(&totp_out).unwrap()["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();
    let code = totp_now(&totp_secret, now_secs);

    let _ = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &["totp", "confirm", "--totp-stdin"],
        vec![code.as_str()],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();

    let _ = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "device",
            "enroll",
            "--device-id",
            "dev_hardening_1",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();

    for (idx, dev_id) in ["dev_hardening_2", "dev_hardening_3"]
        .into_iter()
        .enumerate()
    {
        let extra_cfg = tmp.path().join(format!("cfg_extra_{idx}"));
        test_clock.advance_secs(31);
        let login_code = totp_now(
            &totp_secret,
            u64::try_from(test_clock.now().timestamp()).unwrap(),
        );
        let _ = run_cmd(
            &server_url,
            &extra_cfg,
            &sync_root,
            true,
            &[
                "login",
                "--email",
                "s183_hardening@veil.test",
                "--password-stdin",
                "--totp-stdin",
            ],
            vec!["CorrectHorseBatteryStaple!2026", login_code.as_str()],
            Arc::clone(&cli_clock),
        )
        .await
        .unwrap();
        test_clock.advance_secs(31);
        let enroll_code = totp_now(
            &totp_secret,
            u64::try_from(test_clock.now().timestamp()).unwrap(),
        );
        let _ = run_cmd(
            &server_url,
            &extra_cfg,
            &sync_root,
            true,
            &[
                "device",
                "enroll",
                "--device-id",
                dev_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            vec!["DevicePassphrase!2026", enroll_code.as_str()],
            Arc::clone(&cli_clock),
        )
        .await
        .unwrap();
    }

    let ws_out = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "workspace",
            "create",
            "--name",
            "Sanitization Vault",
            "--device-id",
            "dev_hardening_1",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    let workspace_id = serde_json::from_str::<Value>(&ws_out).unwrap()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Inject hostile ANSI/BiDi sequences into `wkek_stale_reason` on `workspace status`.
    rewrite_retrieve.store(true, Ordering::SeqCst);
    let status_text = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        false,
        &[
            "workspace",
            "status",
            "--workspace-id",
            &workspace_id,
            "--device-id",
            "dev_hardening_1",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    assert!(!status_text.contains('\x1b'));
    assert!(!status_text.contains('\u{202e}'));
    assert!(status_text.contains("\\x1b[31m\\u{202e}spoof"));

    let status_json_raw = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "workspace",
            "status",
            "--workspace-id",
            &workspace_id,
            "--device-id",
            "dev_hardening_1",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    let status_json: Value = serde_json::from_str(&status_json_raw).unwrap();
    assert_eq!(
        status_json["wkek_stale_reason"],
        "DEVICE_REVOKED\x1b[31m\u{202e}spoof"
    );
    rewrite_retrieve.store(false, Ordering::SeqCst);

    // 2. Inject hostile shell-injection + ANSI/BiDi workspace IDs on `device revoke`.
    rewrite_revoke.store(true, Ordering::SeqCst);
    let revoke_text = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        false,
        &[
            "device",
            "revoke",
            "--device-id",
            "dev_hardening_2",
            "--caller-device-id",
            "dev_hardening_1",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    assert!(!revoke_text.contains('\x1b'));
    assert!(!revoke_text.contains('\u{202e}'));
    assert!(revoke_text.contains("ws_ansi\\x1b[31m\\u{202e}x"));
    assert!(
        revoke_text
            .contains("  - --remove-member (invalid workspace_id; recovery command omitted)")
    );
    assert!(revoke_text.contains("  - -h (invalid workspace_id; recovery command omitted)"));
    assert!(revoke_text.contains("  veil workspace rotate-wkek --workspace-id ws_valid_1\n"));
    for line in revoke_text.lines() {
        if line.contains("veil workspace rotate-wkek --workspace-id") {
            assert_eq!(
                line, "  veil workspace rotate-wkek --workspace-id ws_valid_1",
                "hostile or option-like workspace ID must never appear in a rotate-wkek command"
            );
        }
    }

    let revoke_json_raw = run_cmd(
        &server_url,
        &config_dir,
        &sync_root,
        true,
        &[
            "device",
            "revoke",
            "--device-id",
            "dev_hardening_3",
            "--caller-device-id",
            "dev_hardening_1",
            "--passphrase-stdin",
        ],
        vec!["DevicePassphrase!2026"],
        Arc::clone(&cli_clock),
    )
    .await
    .unwrap();
    let revoke_json: Value = serde_json::from_str(&revoke_json_raw).unwrap();
    assert_eq!(
        revoke_json["affected_stale_workspace_ids"],
        json!([
            "ws_valid_1",
            "ws_evil; rm -rf /",
            "ws_ansi\x1b[31m\u{202e}x",
            "--remove-member",
            "-h"
        ])
    );

    proxy_task.abort();
    backend_task.abort();
}
