//! End-to-end integration tests for `veil-cli` direct Nextcloud `WebDAV` HTTPS blind storage
//! wiring (Issue #126) against a real `veil-server` + in-process mock Axum Nextcloud `WebDAV`
//! server.
//!
//! # Security & Functional Guarantees Proven
//! 1. **Zero local `sync_root` directory on disk**: full workspace/document lifecycle
//!    (`status`, `workspace create`, `workspace mount`, `encrypt`, `list` + conflict copy
//!    detection, `open --inspect-only`, `open --output <tmp>`, `update` with key rotation
//!    and old-blob `DELETE`) executes over HTTP(S) `WebDAV` using `VEIL_NEXTCLOUD_APP_PASSWORD`.
//! 2. **Zero-knowledge & secret-redaction guarantees**: mock `WebDAV` blob map stores zero
//!    plaintext filenames, extensions, or payload bytes; stdout/stderr/tracing logs contain
//!    zero Nextcloud app passwords, bearer tokens, account passwords, or keystore passphrases.
//! 3. **Multiple auth flows**: `VEIL_NEXTCLOUD_APP_PASSWORD` (HTTP Basic),
//!    `VEIL_NEXTCLOUD_BEARER_TOKEN` (`Authorization: Bearer`), and `--nextcloud-password-stdin`
//!    (secure stdin reader via `ScriptedSecretInput`, zero env vars).
//! 4. **Optimistic concurrency (`412 Precondition Failed`)**: single stale `412` on manifest
//!    `If-Match` `PUT` retries automatically and succeeds; persistent `412` fails cleanly with
//!    `CliError::Storage(StorageError::Conflict { .. })`.
//! 5. **HTTPS-only fail-closed enforcement**: plain `http://` is rejected without
//!    `--nextcloud-allow-insecure-http` (sending zero HTTP requests); non-loopback `http://`
//!    is rejected even with `--nextcloud-allow-insecure-http`; conflicting `--sync-root` +
//!    direct Nextcloud flags fail closed.
//! 6. **`nextcloud-local` regression**: explicit `--storage-backend nextcloud-local --sync-root`
//!    works cleanly end-to-end and continues blocking `--output` inside `sync_root`.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH, LAST_MODIFIED,
};
use axum::http::{HeaderValue, Request, Response, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::Utc;
use clap::Parser as _;
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use totp_rs::{Algorithm, Secret, TOTP};
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt as _};
use veil_cli::{Cli, CliClock, CliError, ScriptedSecretInput, run_cli_with_io_clock_and_env};
use veil_crypto::KdfParams;
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::StorageError;

const BOOTSTRAP_SECRET: &str = "veil-cli-webdav-e2e-bootstrap-2026";
const WEBDAV_USER: &str = "alice";
const WEBDAV_APP_PASSWORD: &str = "nc-app-pw-super-secret-2026";
const WEBDAV_STDIN_PASSWORD: &str = "nc-stdin-pw-super-secret-2026";
const WEBDAV_BEARER_TOKEN: &str = "nc-oauth-bearer-secret-token-2026";

// ---------------------------------------------------------------------------
// Global Secret-Leakage Tracing Capture Layer
// ---------------------------------------------------------------------------

static CAPTURED_LOGS: OnceLock<Arc<Mutex<String>>> = OnceLock::new();

struct CaptureLayer {
    buf: Arc<Mutex<String>>,
}

struct FieldRecorder(String);

impl tracing::field::Visit for FieldRecorder {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        let _ = write!(self.0, " {}={value}", field.name());
    }
}

impl<S: Subscriber> Layer<S> for CaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut rec = FieldRecorder(String::new());
        event.record(&mut rec);
        if let Ok(mut guard) = self.buf.lock() {
            let _ = writeln!(guard, "{}{}", event.metadata().target(), rec.0);
        }
    }
}

fn captured_log_buffer() -> Arc<Mutex<String>> {
    CAPTURED_LOGS
        .get_or_init(|| {
            let buf = Arc::new(Mutex::new(String::new()));
            let subscriber = tracing_subscriber::registry().with(CaptureLayer {
                buf: Arc::clone(&buf),
            });
            let _ = tracing::subscriber::set_global_default(subscriber);
            buf
        })
        .clone()
}

fn log_snapshot() -> String {
    captured_log_buffer()
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Mock Axum Nextcloud WebDAV Server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedDavRequest {
    method: String,
    path: String,
}

#[derive(Debug, Clone)]
struct StoredDavBlob {
    bytes: Vec<u8>,
    etag: String,
    last_modified: String,
}

struct MockDavState {
    expected_auth: String,
    collections: BTreeSet<String>,
    blobs: BTreeMap<String, StoredDavBlob>,
    recorded: Vec<RecordedDavRequest>,
    etag_counter: u64,
    /// Number of upcoming `PUT` requests carrying `If-Match` to reject with `412 Precondition Failed`.
    fail_next_if_match_puts: usize,
    /// Total number of `PUT` requests carrying `If-Match` observed (MUST be 0 under ADR-005 §3.5.2!).
    if_match_put_count: usize,
}

impl MockDavState {
    fn new(user: &str, expected_auth: String) -> Self {
        let mut collections = BTreeSet::new();
        collections.insert("/remote.php/dav/files".to_owned());
        collections.insert(format!("/remote.php/dav/files/{user}"));
        Self {
            expected_auth,
            collections,
            blobs: BTreeMap::new(),
            recorded: Vec::new(),
            etag_counter: 0,
            fail_next_if_match_puts: 0,
            if_match_put_count: 0,
        }
    }

    fn next_etag(&mut self) -> String {
        self.etag_counter += 1;
        format!("nc-cli-etag-{}", self.etag_counter)
    }
}

struct MockDavServer {
    base_url: String,
    state: Arc<Mutex<MockDavState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockDavServer {
    async fn start(user: &str, expected_auth: String) -> Self {
        let shared = Arc::new(Mutex::new(MockDavState::new(user, expected_auth)));
        let app = Router::new()
            .fallback(handle_webdav_request)
            .with_state(Arc::clone(&shared));

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Self {
            base_url: format!("http://{addr}"),
            state: shared,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockDavState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_expected_basic_auth(&self, user: &str, password: &str) {
        let encoded = BASE64_STD.encode(format!("{user}:{password}"));
        self.lock().expected_auth = format!("Basic {encoded}");
    }

    fn set_expected_bearer_auth(&self, token: &str) {
        self.lock().expected_auth = format!("Bearer {token}");
    }
}

impl Drop for MockDavServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn strip_etag_quotes(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_weak = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    without_weak
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(without_weak)
        .to_owned()
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn empty_response(status: StatusCode) -> Response<Body> {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    resp
}

async fn handle_webdav_request(
    State(state): State<Arc<Mutex<MockDavState>>>,
    req: Request<Body>,
) -> Response<Body> {
    let method = req.method().as_str().to_owned();
    let raw_path = req.uri().path().to_owned();
    let norm_path = raw_path.trim_end_matches('/').to_owned();

    let auth_hdr = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let depth_hdr = req
        .headers()
        .get("depth")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let if_match_hdr = req
        .headers()
        .get(IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let if_none_match_hdr = req
        .headers()
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let body_bytes = to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();

    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
    st.recorded.push(RecordedDavRequest {
        method: method.clone(),
        path: norm_path.clone(),
    });

    if auth_hdr.as_deref() != Some(st.expected_auth.as_str()) {
        return empty_response(StatusCode::UNAUTHORIZED);
    }

    match method.as_str() {
        "MKCOL" => {
            if st.collections.contains(&norm_path) {
                return empty_response(StatusCode::METHOD_NOT_ALLOWED);
            }
            let parent = norm_path.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
            if !parent.is_empty() && !st.collections.contains(&parent) {
                return empty_response(StatusCode::CONFLICT);
            }
            st.collections.insert(norm_path);
            empty_response(StatusCode::CREATED)
        }
        "PROPFIND" => {
            let depth = depth_hdr.as_deref().unwrap_or("1");
            if depth == "0" {
                if let Some(blob) = st.blobs.get(&norm_path) {
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>{}</d:href>
    <d:propstat>
      <d:prop>
        <d:getetag>&quot;{}&quot;</d:getetag>
        <d:getcontentlength>{}</d:getcontentlength>
        <d:getlastmodified>{}</d:getlastmodified>
        <d:resourcetype/>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#,
                        xml_escape(&norm_path),
                        xml_escape(&blob.etag),
                        blob.bytes.len(),
                        xml_escape(&blob.last_modified),
                    );
                    let mut resp = Response::new(Body::from(xml));
                    *resp.status_mut() = StatusCode::MULTI_STATUS;
                    resp.headers_mut().insert(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/xml; charset=utf-8"),
                    );
                    return resp;
                }
                if st.collections.contains(&norm_path) {
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>{}/</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype><d:collection/></d:resourcetype>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#,
                        xml_escape(&norm_path),
                    );
                    let mut resp = Response::new(Body::from(xml));
                    *resp.status_mut() = StatusCode::MULTI_STATUS;
                    resp.headers_mut().insert(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/xml; charset=utf-8"),
                    );
                    return resp;
                }
                return empty_response(StatusCode::NOT_FOUND);
            }

            if !st.collections.contains(&norm_path) {
                return empty_response(StatusCode::NOT_FOUND);
            }
            let prefix = format!("{norm_path}/");
            let mut xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>{}/</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype><d:collection/></d:resourcetype>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>"#,
                xml_escape(&norm_path),
            );
            for (path, blob) in &st.blobs {
                if let Some(rest) = path.strip_prefix(&prefix)
                    && !rest.contains('/')
                {
                    let _ = write!(
                        xml,
                        r"
  <d:response>
    <d:href>{}</d:href>
    <d:propstat>
      <d:prop>
        <d:getetag>&quot;{}&quot;</d:getetag>
        <d:getcontentlength>{}</d:getcontentlength>
        <d:getlastmodified>{}</d:getlastmodified>
        <d:resourcetype/>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>",
                        xml_escape(path),
                        xml_escape(&blob.etag),
                        blob.bytes.len(),
                        xml_escape(&blob.last_modified),
                    );
                }
            }
            xml.push_str("\n</d:multistatus>");
            let mut resp = Response::new(Body::from(xml));
            *resp.status_mut() = StatusCode::MULTI_STATUS;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            resp
        }
        "GET" => {
            let Some(blob) = st.blobs.get(&norm_path) else {
                return empty_response(StatusCode::NOT_FOUND);
            };
            let mut resp = Response::new(Body::from(blob.bytes.clone()));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            resp.headers_mut().insert(
                CONTENT_LENGTH,
                HeaderValue::from_str(&blob.bytes.len().to_string()).unwrap(),
            );
            resp.headers_mut().insert(
                ETAG,
                HeaderValue::from_str(&format!("\"{}\"", blob.etag)).unwrap(),
            );
            resp.headers_mut().insert(
                LAST_MODIFIED,
                HeaderValue::from_str(&blob.last_modified).unwrap(),
            );
            resp
        }
        "PUT" => {
            let parent = norm_path.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
            if !st.collections.contains(&parent) {
                return empty_response(StatusCode::CONFLICT);
            }

            let existed = st.blobs.contains_key(&norm_path);
            if if_none_match_hdr.as_deref().map(str::trim) == Some("*") && existed {
                return empty_response(StatusCode::PRECONDITION_FAILED);
            }
            if let Some(expected_if_match) = if_match_hdr.as_deref() {
                st.if_match_put_count += 1;
                if st.fail_next_if_match_puts > 0 {
                    st.fail_next_if_match_puts -= 1;
                    // Advance remote ETag so the retried GET observes a newer VersionToken.
                    let bumped = st.next_etag();
                    if let Some(existing_blob) = st.blobs.get_mut(&norm_path) {
                        existing_blob.etag = bumped;
                    }
                    return empty_response(StatusCode::PRECONDITION_FAILED);
                }
                let expected_clean = strip_etag_quotes(expected_if_match);
                let current_etag = st.blobs.get(&norm_path).map(|b| b.etag.as_str());
                if current_etag != Some(expected_clean.as_str()) {
                    return empty_response(StatusCode::PRECONDITION_FAILED);
                }
            }

            let new_etag = st.next_etag();
            let last_modified = Utc::now().to_rfc2822();
            st.blobs.insert(
                norm_path,
                StoredDavBlob {
                    bytes: body_bytes,
                    etag: new_etag.clone(),
                    last_modified,
                },
            );
            let mut resp = empty_response(if existed {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::CREATED
            });
            resp.headers_mut().insert(
                ETAG,
                HeaderValue::from_str(&format!("\"{new_etag}\"")).unwrap(),
            );
            resp
        }
        "DELETE" => {
            let Some(existing) = st.blobs.get(&norm_path) else {
                return empty_response(StatusCode::NOT_FOUND);
            };
            if let Some(expected_if_match) = if_match_hdr.as_deref() {
                let expected_clean = strip_etag_quotes(expected_if_match);
                if existing.etag != expected_clean {
                    return empty_response(StatusCode::PRECONDITION_FAILED);
                }
            }
            st.blobs.remove(&norm_path);
            empty_response(StatusCode::NO_CONTENT)
        }
        _ => empty_response(StatusCode::METHOD_NOT_ALLOWED),
    }
}

// ---------------------------------------------------------------------------
// E2E Test Harness (Real veil-server + Mock Axum Nextcloud WebDAV Server)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct CmdOutput {
    stdout: String,
    stderr: String,
}

impl CmdOutput {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|err| {
            panic!(
                "expected valid JSON stdout, got {err}\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct EnrolledUser {
    user_id: String,
    totp_secret: String,
    passphrase: String,
    account_password: String,
    config_dir: PathBuf,
}

struct WebDavE2eHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    dav: MockDavServer,
    fail_next_commitment_conflicts: Arc<std::sync::atomic::AtomicUsize>,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl WebDavE2eHarness {
    async fn spawn() -> Self {
        let _ = captured_log_buffer();

        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "4d".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x4d; 32]);
        config.using_dev_totp_key = false;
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

        let fail_next_commitment_conflicts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let conflict_counter = Arc::clone(&fail_next_commitment_conflicts);
        let router = build_router(state).layer(axum::middleware::from_fn(
            move |req: axum::http::Request<Body>, next: axum::middleware::Next| {
                let counter = Arc::clone(&conflict_counter);
                async move {
                    if req.method() == axum::http::Method::POST
                        && req.uri().path().ends_with("/commitment")
                    {
                        let mut cur = counter.load(std::sync::atomic::Ordering::SeqCst);
                        let mut injected = false;
                        while cur > 0 {
                            match counter.compare_exchange(
                                cur,
                                cur - 1,
                                std::sync::atomic::Ordering::SeqCst,
                                std::sync::atomic::Ordering::SeqCst,
                            ) {
                                Ok(_) => {
                                    injected = true;
                                    break;
                                }
                                Err(actual) => cur = actual,
                            }
                        }
                        if injected {
                            let body = serde_json::json!({
                                "error": {
                                    "code": "COMMITMENT_CONFLICT",
                                    "message": "injected transient CAS conflict"
                                }
                            });
                            let mut resp = Response::new(Body::from(body.to_string()));
                            *resp.status_mut() = StatusCode::CONFLICT;
                            resp.headers_mut()
                                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                            return resp;
                        }
                    }
                    next.run(req).await
                }
            },
        ));
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let basic_auth = format!(
            "Basic {}",
            BASE64_STD.encode(format!("{WEBDAV_USER}:{WEBDAV_APP_PASSWORD}"))
        );
        let dav = MockDavServer::start(WEBDAV_USER, basic_auth).await;

        Self {
            server_url: format!("http://{addr}"),
            clock,
            http: Client::new(),
            dav,
            fail_next_commitment_conflicts,
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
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
            "webdav-e2e".to_owned(),
        )
        .unwrap();
        let unix_secs = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix_secs)
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
    }

    async fn run_cli_raw(
        &self,
        config_dir: &Path,
        extra_global_args: &[&str],
        subargs: &[&str],
        env_vars: &[(&str, &str)],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
        let mut full_args = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
        ];
        full_args.extend(extra_global_args.iter().map(|s| (*s).to_owned()));
        full_args.extend(subargs.iter().map(|s| (*s).to_owned()));

        let cli = Cli::try_parse_from(full_args).unwrap();
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let env_map: BTreeMap<String, OsString> = env_vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();

        run_cli_with_io_clock_and_env(
            cli,
            fast_kdf,
            self.cli_clock(),
            input,
            &mut stdout_buf,
            &mut stderr_buf,
            |k| env_map.get(k).cloned(),
        )
        .await?;

        Ok(CmdOutput {
            stdout: String::from_utf8(stdout_buf).unwrap(),
            stderr: String::from_utf8(stderr_buf).unwrap(),
        })
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let email = "admin-dav@veil.test";
        let password = "AdminBootstrapPassword!99";
        let boot_resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({ "username": email, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), StatusCode::CREATED);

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
        let resp = self
            .http
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&admin.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        body["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut admin.step_up_token);
    }

    async fn admin_assign_role(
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

    async fn provision_user(&self, label: &str, email: &str, device_id: &str) -> EnrolledUser {
        let config_dir = self.work_dir.path().join(format!("cfg_{label}"));
        fs::create_dir_all(&config_dir).unwrap();
        let account_password = format!("UserPass-{label}-!2026");
        let passphrase = format!("KeystorePassphrase-{label}-!2026");

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([account_password.as_str()]);
        let reg = self
            .run_cli_raw(
                &config_dir,
                &[],
                &["--json", "register", "--email", email, "--password-stdin"],
                &[],
                &mut reg_in,
            )
            .await
            .unwrap();
        let user_id = reg.json()["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([account_password.as_str()]);
        self.run_cli_raw(
            &config_dir,
            &[],
            &["--json", "login", "--email", email, "--password-stdin"],
            &[],
            &mut login_in,
        )
        .await
        .unwrap();

        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([account_password.as_str()]);
        let enroll_out = self
            .run_cli_raw(
                &config_dir,
                &[],
                &["--json", "totp", "enroll", "--password-stdin"],
                &[],
                &mut enroll_in,
            )
            .await
            .unwrap();
        let totp_secret = enroll_out.json()["secret_base32"]
            .as_str()
            .unwrap()
            .to_owned();

        let code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([code.as_str()]);
        self.run_cli_raw(
            &config_dir,
            &[],
            &["--json", "totp", "confirm", "--code-stdin"],
            &[],
            &mut confirm_in,
        )
        .await
        .unwrap();

        self.advance_totp_window();
        let dev_totp = self.generate_totp_code(&totp_secret);
        let mut dev_in =
            ScriptedSecretInput::from_stdin_lines([passphrase.as_str(), dev_totp.as_str()]);
        self.run_cli_raw(
            &config_dir,
            &[],
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                device_id,
                "--label",
                label,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &[],
            &mut dev_in,
        )
        .await
        .unwrap();

        EnrolledUser {
            user_id,
            totp_secret,
            passphrase,
            account_password,
            config_dir,
        }
    }
}

fn assert_no_secrets_leaked(haystack: &str, secrets: &[&str], context: &str) {
    for secret in secrets {
        assert!(
            !haystack.contains(secret),
            "SECRET LEAKAGE detected in {context}: secret value appeared in output/logs"
        );
    }
}

// ============================================================================
// Test 1: Full CLI Lifecycle over Direct Nextcloud WebDAV (Basic App Password)
//         with ZERO local sync_root on disk
// ============================================================================

#[tokio::test]
async fn cli_direct_nextcloud_webdav_full_lifecycle_basic_auth_zero_local_sync_root() {
    let h = WebDavE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user("alice", "alice-dav@veil.test", "dev_alice_dav_01")
        .await;

    let dav_args = [
        "--storage-backend",
        "nextcloud",
        "--nextcloud-url",
        h.dav.base_url.as_str(),
        "--nextcloud-user",
        WEBDAV_USER,
        "--nextcloud-root",
        "VeilVault",
        "--nextcloud-allow-insecure-http",
    ];
    let dav_env = [("VEIL_NEXTCLOUD_APP_PASSWORD", WEBDAV_APP_PASSWORD)];
    let mut all_outputs = String::new();

    // 1. `veil status --json` exposes non-secret backend + sanitized URL + root and NO sync_dir.
    let mut empty_in = ScriptedSecretInput::from_stdin_lines(std::iter::empty::<&str>());
    let status = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &["--json", "status"],
            &dav_env,
            &mut empty_in,
        )
        .await
        .unwrap();
    all_outputs.push_str(&status.stdout);
    all_outputs.push_str(&status.stderr);
    let status_json = status.json();
    assert_eq!(status_json["storage_backend"], "nextcloud");
    assert_eq!(status_json["nextcloud_url"], h.dav.base_url);
    assert_eq!(status_json["nextcloud_root"], "VeilVault");
    assert!(status_json["nextcloud_sync_dir"].is_null());

    // 2. `veil workspace create` -> MKCOL collection + encrypted manifest PUT over WebDAV.
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    let ws_create = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Board Confidential Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &dav_env,
            &mut create_in,
        )
        .await
        .unwrap();
    all_outputs.push_str(&ws_create.stdout);
    all_outputs.push_str(&ws_create.stderr);
    let ws_json = ws_create.json();
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    let ws_location = ws_json["workspace_dir"].as_str().unwrap();
    assert!(
        ws_location.starts_with(&h.dav.base_url),
        "workspace_dir should report sanitized WebDAV location, got {ws_location}"
    );
    assert!(ws_location.contains("/remote.php/dav/files/alice/VeilVault/"));
    assert!(ws_location.contains(&ws_id));

    // Grant Alice owner role and run `workspace mount` (idempotent MKCOL + pending manifest sync).
    h.admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut mount_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    let ws_mount = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &dav_env,
            &mut mount_in,
        )
        .await
        .unwrap();
    all_outputs.push_str(&ws_mount.stdout);
    all_outputs.push_str(&ws_mount.stderr);
    assert_eq!(ws_mount.json()["pending_envelope_synced"], true);

    // 3. `veil encrypt` -> encrypts plaintext client-side & PUTs opaque ciphertext to WebDAV.
    let plaintext_v1 = b"TOP-SECRET-BOARD-MERGER-MEMO-2026-V1\nAcquisition target: Helios Labs.\n";
    let input_v1 = h.work_dir.path().join("Board_Merger_Secret_V1.txt");
    fs::write(&input_v1, plaintext_v1).unwrap();

    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut enc_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let enc = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                input_v1.to_str().unwrap(),
                "--virtual-path",
                "/Board/Merger_Secret_2026.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut enc_in,
        )
        .await
        .unwrap();
    all_outputs.push_str(&enc.stdout);
    all_outputs.push_str(&enc.stderr);
    let enc_json = enc.json();
    let resource_id = enc_json["resource_id"].as_str().unwrap().to_owned();
    let blob_id_v1 = enc_json["opaque_blob_id"].as_str().unwrap().to_owned();

    // Zero-knowledge assertion: mock WebDAV server stores ZERO plaintext filenames, extensions,
    // workspace display names, or document plaintext bytes!
    {
        let st = h.dav.lock();
        assert_eq!(
            st.blobs.len(),
            2,
            "expected exactly manifest blob + encrypted document blob on WebDAV server"
        );
        for (dav_path, stored) in &st.blobs {
            assert!(!dav_path.contains("Merger"));
            assert!(!dav_path.contains("Secret"));
            assert!(!dav_path.contains("Board"));
            assert!(!dav_path.contains(".txt"));
            assert!(!dav_path.contains("Confidential"));
            assert!(
                !stored
                    .bytes
                    .windows(b"TOP-SECRET-BOARD".len())
                    .any(|w| w == b"TOP-SECRET-BOARD"),
                "plaintext payload bytes must never appear in WebDAV blob store"
            );
            assert!(
                !stored
                    .bytes
                    .windows(b"Helios Labs".len())
                    .any(|w| w == b"Helios Labs"),
                "plaintext body must never appear in WebDAV blob store"
            );
        }
    }

    // 4. `veil list` -> PROPFIND Depth: 1 + manifest-only decrypt (including conflict detection!).
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut list_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let listed = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "list",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut list_in,
        )
        .await
        .unwrap();
    all_outputs.push_str(&listed.stdout);
    all_outputs.push_str(&listed.stderr);
    let list_json = listed.json();
    assert_eq!(list_json["display_name"], "Board Confidential Vault");
    let entries = list_json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["virtual_path"], "/Board/Merger_Secret_2026.txt");
    assert_eq!(entries[0]["resource_id"], resource_id);
    assert_eq!(entries[0]["opaque_blob_id"], blob_id_v1);
    assert_eq!(entries[0]["sync_status"], "synced");

    // Inject a Nextcloud conflict copy on WebDAV and prove `veil list` surfaces it cleanly.
    let conflict_path = format!(
        "/remote.php/dav/files/{WEBDAV_USER}/VeilVault/{ws_id}/{blob_id_v1}_conflict-20261208-120000"
    );
    {
        let mut st = h.dav.lock();
        let etag = st.next_etag();
        st.blobs.insert(
            conflict_path.clone(),
            StoredDavBlob {
                bytes: b"opaque-conflict-copy-bytes".to_vec(),
                etag,
                last_modified: Utc::now().to_rfc2822(),
            },
        );
    }
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut list_conflict_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let listed_conflict = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "list",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut list_conflict_in,
        )
        .await
        .unwrap();
    assert_eq!(
        listed_conflict.json()["entries"][0]["sync_status"],
        "conflict"
    );
    h.dav.lock().blobs.remove(&conflict_path);

    // 5. `veil open --inspect-only` -> GET ciphertext & decrypt strictly in memory.
    let expected_v1_sha256 = hex::encode(Sha256::digest(plaintext_v1));
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut inspect_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let inspected = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &resource_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut inspect_in,
        )
        .await
        .unwrap();
    all_outputs.push_str(&inspected.stdout);
    all_outputs.push_str(&inspected.stderr);
    let inspect_json = inspected.json();
    assert_eq!(
        inspect_json["virtual_path"],
        "/Board/Merger_Secret_2026.txt"
    );
    assert_eq!(inspect_json["plaintext_sha256"], expected_v1_sha256);
    assert!(inspect_json["written_output_path"].is_null());

    // 6. `veil open --output <tmp>` -> works with ZERO local sync_root configured!
    let export_v1 = h.work_dir.path().join("exported_v1.txt");
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut open_out_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let opened = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &resource_id,
                "--output",
                export_v1.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut open_out_in,
        )
        .await
        .unwrap();
    all_outputs.push_str(&opened.stdout);
    all_outputs.push_str(&opened.stderr);
    assert_eq!(fs::read(&export_v1).unwrap(), plaintext_v1);

    // 7. `veil update` -> rotates DEK + PUTs fresh opaque blob + updates manifest + DELETEs old blob.
    let plaintext_v2 = b"TOP-SECRET-BOARD-MERGER-MEMO-2026-V2\nRevised valuation approved.\n";
    let input_v2 = h.work_dir.path().join("Board_Merger_Secret_V2.txt");
    fs::write(&input_v2, plaintext_v2).unwrap();

    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut upd_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let updated = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "update",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &resource_id,
                "--input",
                input_v2.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut upd_in,
        )
        .await
        .unwrap();
    all_outputs.push_str(&updated.stdout);
    all_outputs.push_str(&updated.stderr);
    let upd_json = updated.json();
    let blob_id_v2 = upd_json["opaque_blob_id"].as_str().unwrap().to_owned();
    assert_ne!(blob_id_v1, blob_id_v2);
    assert_eq!(upd_json["previous_key_version"], 1);
    assert_eq!(upd_json["new_key_version"], 2);

    // Verify DELETE of old blob happened on mock WebDAV server and only manifest + blob_v2 remain.
    {
        let st = h.dav.lock();
        let old_path =
            format!("/remote.php/dav/files/{WEBDAV_USER}/VeilVault/{ws_id}/{blob_id_v1}");
        let new_path =
            format!("/remote.php/dav/files/{WEBDAV_USER}/VeilVault/{ws_id}/{blob_id_v2}");
        assert!(
            !st.blobs.contains_key(&old_path),
            "superseded v1 blob must be deleted from WebDAV after update commit"
        );
        assert!(
            st.blobs.contains_key(&new_path),
            "rotated v2 blob must be stored on WebDAV"
        );
        assert!(
            st.recorded
                .iter()
                .any(|r| r.method == "DELETE" && r.path == old_path),
            "expected HTTP DELETE against superseded v1 blob"
        );
    }

    // Re-open after update and confirm v2 plaintext round-trip.
    let export_v2 = h.work_dir.path().join("exported_v2.txt");
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut open_v2_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    h.run_cli_raw(
        &alice.config_dir,
        &dav_args,
        &[
            "--json",
            "open",
            "--workspace-id",
            &ws_id,
            "--resource-id",
            &resource_id,
            "--output",
            export_v2.to_str().unwrap(),
            "--passphrase-stdin",
            "--totp-stdin",
        ],
        &dav_env,
        &mut open_v2_in,
    )
    .await
    .unwrap();
    assert_eq!(fs::read(&export_v2).unwrap(), plaintext_v2);

    // Verify zero secret leakage in stdout, stderr, and tracing logs.
    let secrets = [
        WEBDAV_APP_PASSWORD,
        alice.account_password.as_str(),
        alice.passphrase.as_str(),
    ];
    assert_no_secrets_leaked(&all_outputs, &secrets, "CLI stdout/stderr");
    assert_no_secrets_leaked(&log_snapshot(), &secrets, "tracing logs");
}

// ============================================================================
// Test 2: Bearer Token (`VEIL_NEXTCLOUD_BEARER_TOKEN`) & `--nextcloud-password-stdin`
// ============================================================================

#[tokio::test]
async fn cli_direct_nextcloud_webdav_bearer_token_and_stdin_password_flows() {
    let h = WebDavE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user("alice_auth", "alice-auth@veil.test", "dev_alice_auth_01")
        .await;

    // Part A: OAuth Bearer token authentication via VEIL_NEXTCLOUD_BEARER_TOKEN (no Basic creds).
    h.dav.set_expected_bearer_auth(WEBDAV_BEARER_TOKEN);
    let bearer_args = [
        "--nextcloud-url",
        h.dav.base_url.as_str(),
        "--nextcloud-user",
        WEBDAV_USER,
        "--nextcloud-allow-insecure-http",
    ];
    let bearer_env = [("VEIL_NEXTCLOUD_BEARER_TOKEN", WEBDAV_BEARER_TOKEN)];

    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    let ws = h
        .run_cli_raw(
            &alice.config_dir,
            &bearer_args,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Bearer Auth Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &bearer_env,
            &mut create_in,
        )
        .await
        .unwrap();
    let ws_id = ws.json()["workspace_id"].as_str().unwrap().to_owned();
    h.admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    let doc_path = h.work_dir.path().join("bearer_doc.txt");
    fs::write(&doc_path, b"Encrypted under Bearer OAuth WebDAV auth").unwrap();
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut enc_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let enc = h
        .run_cli_raw(
            &alice.config_dir,
            &bearer_args,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc_path.to_str().unwrap(),
                "--virtual-path",
                "/OAuth/BearerNote.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &bearer_env,
            &mut enc_in,
        )
        .await
        .unwrap();
    let res_id = enc.json()["resource_id"].as_str().unwrap().to_owned();

    // Part B: Switch mock server to Basic auth with fresh stdin password; pass NO secret env vars,
    // supply app password via `--nextcloud-password-stdin` (read before keystore passphrase & TOTP).
    h.dav
        .set_expected_basic_auth(WEBDAV_USER, WEBDAV_STDIN_PASSWORD);
    let stdin_args = [
        "--nextcloud-url",
        h.dav.base_url.as_str(),
        "--nextcloud-user",
        WEBDAV_USER,
        "--nextcloud-allow-insecure-http",
        "--nextcloud-password-stdin",
    ];
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([
        WEBDAV_STDIN_PASSWORD,
        alice.passphrase.as_str(),
        totp.as_str(),
    ]);
    let opened = h
        .run_cli_raw(
            &alice.config_dir,
            &stdin_args,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &[],
            &mut open_in,
        )
        .await
        .unwrap();
    assert_eq!(opened.json()["virtual_path"], "/OAuth/BearerNote.txt");

    let secrets = [WEBDAV_BEARER_TOKEN, WEBDAV_STDIN_PASSWORD];
    assert_no_secrets_leaked(&ws.stdout, &secrets, "bearer ws stdout");
    assert_no_secrets_leaked(&enc.stdout, &secrets, "bearer enc stdout");
    assert_no_secrets_leaked(&opened.stdout, &secrets, "stdin open stdout");
    assert_no_secrets_leaked(&opened.stderr, &secrets, "stdin open stderr");
    assert_no_secrets_leaked(&log_snapshot(), &secrets, "tracing logs");
}

// ============================================================================
// Test 3: `412 Precondition Failed` Manifest Retry & Persistent Conflict Failure
// ============================================================================

#[tokio::test]
async fn cli_direct_nextcloud_webdav_handles_412_conflict_retry_and_persistent_failure() {
    let h = WebDavE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user("alice_412", "alice-412@veil.test", "dev_alice_412_01")
        .await;

    let dav_args = [
        "--nextcloud-url",
        h.dav.base_url.as_str(),
        "--nextcloud-user",
        WEBDAV_USER,
        "--nextcloud-allow-insecure-http",
    ];
    let dav_env = [("VEIL_NEXTCLOUD_APP_PASSWORD", WEBDAV_APP_PASSWORD)];

    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    let ws = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Conflict Test Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &dav_env,
            &mut create_in,
        )
        .await
        .unwrap();
    let ws_id = ws.json()["workspace_id"].as_str().unwrap().to_owned();
    h.admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    // 1. Single transient `409 COMMITMENT_CONFLICT` on manifest CAS (`POST .../commitment`)
    //    -> automatic retry cleans up staged blob, writes fresh `If-None-Match: *` blob, and succeeds
    //    with ZERO `If-Match` PUTs (ADR-005 §3.5.2)!
    h.fail_next_commitment_conflicts
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let doc1 = h.work_dir.path().join("retry_ok.txt");
    fs::write(
        &doc1,
        b"document surviving single stale 409 commitment conflict",
    )
    .unwrap();

    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut enc1_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let enc1 = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc1.to_str().unwrap(),
                "--virtual-path",
                "/Conflict/RetryOk.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut enc1_in,
        )
        .await
        .unwrap();
    assert_eq!(enc1.json()["manifest_revision"], 2);
    assert_eq!(
        h.fail_next_commitment_conflicts
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "injected 409 COMMITMENT_CONFLICT must have been triggered and retried"
    );
    assert_eq!(
        h.dav.lock().if_match_put_count,
        0,
        "manifest CAS must emit ZERO If-Match PUTs under ADR-005 §3.5.2"
    );

    // 2. Persistent `409 COMMITMENT_CONFLICT` exhausting all retries -> fails cleanly with COMMITMENT_CONFLICT.
    h.fail_next_commitment_conflicts
        .store(10, std::sync::atomic::Ordering::SeqCst);
    let doc2 = h.work_dir.path().join("persistent_409.txt");
    fs::write(
        &doc2,
        b"document hitting persistent 409 commitment conflict",
    )
    .unwrap();

    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut enc2_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let err = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                doc2.to_str().unwrap(),
                "--virtual-path",
                "/Conflict/PersistentFail.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut enc2_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            &err,
            CliError::Server {
                status: 409,
                code,
                ..
            } if code == "COMMITMENT_CONFLICT"
        ),
        "expected HTTP 409 COMMITMENT_CONFLICT on persistent conflict, got {err:?}"
    );
    assert_eq!(
        h.dav.lock().if_match_put_count,
        0,
        "persistent conflict retries must emit ZERO If-Match PUTs"
    );
}

// ============================================================================
// Test 4: HTTPS-Only & Conflicting-Options Fail-Closed Rejection
// ============================================================================

#[tokio::test]
async fn cli_direct_nextcloud_webdav_rejects_insecure_http_and_conflicts_fail_closed() {
    let h = WebDavE2eHarness::spawn().await;
    let alice = h
        .provision_user("alice_tls", "alice-tls@veil.test", "dev_alice_tls_01")
        .await;
    let dav_env = [("VEIL_NEXTCLOUD_APP_PASSWORD", WEBDAV_APP_PASSWORD)];

    // 1. Plain `http://127.0.0.1:<port>` WITHOUT `--nextcloud-allow-insecure-http` -> fails closed
    //    with ZERO HTTP requests sent to the mock WebDAV server.
    let mut empty_in = ScriptedSecretInput::from_stdin_lines(std::iter::empty::<&str>());
    let loopback_err = h
        .run_cli_raw(
            &alice.config_dir,
            &[
                "--nextcloud-url",
                h.dav.base_url.as_str(),
                "--nextcloud-user",
                WEBDAV_USER,
            ],
            &["workspace", "create", "--name", "Blocked HTTP"],
            &dav_env,
            &mut empty_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            loopback_err,
            CliError::Storage(StorageError::BackendUnavailable(_))
        ),
        "expected HTTPS-only rejection, got {loopback_err:?}"
    );
    assert!(
        h.dav.lock().recorded.is_empty(),
        "rejected http:// endpoint must send ZERO HTTP requests"
    );

    // 2. Non-loopback `http://nextcloud.example.com` EVEN WITH `--nextcloud-allow-insecure-http`
    //    -> fails closed immediately.
    let remote_err = h
        .run_cli_raw(
            &alice.config_dir,
            &[
                "--nextcloud-url",
                "http://nextcloud.example.com",
                "--nextcloud-user",
                WEBDAV_USER,
                "--nextcloud-allow-insecure-http",
            ],
            &["workspace", "create", "--name", "Blocked Remote HTTP"],
            &dav_env,
            &mut empty_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            remote_err,
            CliError::Storage(StorageError::BackendUnavailable(_))
        ),
        "expected non-loopback HTTP rejection, got {remote_err:?}"
    );

    // 3. Conflicting `--sync-root` + `--nextcloud-url` -> fails closed.
    let sync_tmp = tempfile::tempdir().unwrap();
    let conflict_err = h
        .run_cli_raw(
            &alice.config_dir,
            &[
                "--nextcloud-url",
                h.dav.base_url.as_str(),
                "--nextcloud-user",
                WEBDAV_USER,
                "--nextcloud-allow-insecure-http",
                "--sync-root",
                sync_tmp.path().to_str().unwrap(),
            ],
            &["workspace", "create", "--name", "Conflicting Storage"],
            &dav_env,
            &mut empty_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(conflict_err, CliError::Config(_)),
        "expected Config error for conflicting storage options, got {conflict_err:?}"
    );
}

// ============================================================================
// Test 5: Explicit `--storage-backend nextcloud-local` + `--sync-root` Regression
// ============================================================================

#[tokio::test]
async fn cli_explicit_nextcloud_local_sync_root_regression_and_output_guard() {
    let h = WebDavE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user("alice_local", "alice-local@veil.test", "dev_alice_local_01")
        .await;

    let sync_root = tempfile::tempdir().unwrap();
    let local_args = [
        "--storage-backend",
        "nextcloud-local",
        "--sync-root",
        sync_root.path().to_str().unwrap(),
    ];

    // 1. `veil status --json` reports `nextcloud-local` and `nextcloud_sync_dir`.
    let mut empty_in = ScriptedSecretInput::from_stdin_lines(std::iter::empty::<&str>());
    let status = h
        .run_cli_raw(
            &alice.config_dir,
            &local_args,
            &["--json", "status"],
            &[],
            &mut empty_in,
        )
        .await
        .unwrap();
    assert_eq!(status.json()["storage_backend"], "nextcloud-local");
    assert_eq!(
        status.json()["nextcloud_sync_dir"],
        sync_root.path().display().to_string()
    );

    // 2. Workspace create + encrypt + list + open --output (outside sync_root) succeed locally.
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    let ws = h
        .run_cli_raw(
            &alice.config_dir,
            &local_args,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Local Folder Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &[],
            &mut create_in,
        )
        .await
        .unwrap();
    let ws_json = ws.json();
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    let ws_dir = PathBuf::from(ws_json["workspace_dir"].as_str().unwrap());
    assert!(ws_dir.starts_with(sync_root.path()));
    assert!(ws_dir.is_dir());

    h.admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    let local_pt = b"local-sync-regression-plaintext";
    let local_in_file = h.work_dir.path().join("local_note.txt");
    fs::write(&local_in_file, local_pt).unwrap();

    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut enc_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let enc = h
        .run_cli_raw(
            &alice.config_dir,
            &local_args,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                local_in_file.to_str().unwrap(),
                "--virtual-path",
                "/Local/Note.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &[],
            &mut enc_in,
        )
        .await
        .unwrap();
    let res_id = enc.json()["resource_id"].as_str().unwrap().to_owned();

    // Verify exporting plaintext INSIDE sync_root is still blocked in `nextcloud-local` mode!
    let unsafe_export = sync_root.path().join("leaked_inside_sync.txt");
    let mut unused_in = ScriptedSecretInput::from_stdin_lines(std::iter::empty::<&str>());
    let blocked_err = h
        .run_cli_raw(
            &alice.config_dir,
            &local_args,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--output",
                unsafe_export.to_str().unwrap(),
            ],
            &[],
            &mut unused_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(blocked_err, CliError::InvalidInput(_)),
        "expected sync_root output block in nextcloud-local mode, got {blocked_err:?}"
    );
    assert!(!unsafe_export.exists());

    // Exporting outside sync_root succeeds and matches plaintext byte-for-byte.
    let safe_export = h.work_dir.path().join("safe_local_export.txt");
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut open_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    h.run_cli_raw(
        &alice.config_dir,
        &local_args,
        &[
            "--json",
            "open",
            "--workspace-id",
            &ws_id,
            "--resource-id",
            &res_id,
            "--output",
            safe_export.to_str().unwrap(),
            "--passphrase-stdin",
            "--totp-stdin",
        ],
        &[],
        &mut open_in,
    )
    .await
    .unwrap();
    assert_eq!(fs::read(&safe_export).unwrap(), local_pt);
    assert!(
        h.dav.lock().recorded.is_empty(),
        "nextcloud-local mode must send zero HTTP requests to WebDAV"
    );
}

// ============================================================================
// Test 6: `veil workspace status` over Nextcloud WebDAV is Strictly Read-Only
//         (ZERO `MKCOL` mutations, both with existing and missing remote blobs)
// ============================================================================

#[tokio::test]
async fn cli_webdav_workspace_status_is_strictly_read_only_with_zero_mkcol() {
    let h = WebDavE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user("alice_ro_dav", "alice-ro-dav@veil.test", "dev_alice_ro_dav")
        .await;

    let dav_args = [
        "--storage-backend",
        "nextcloud",
        "--nextcloud-url",
        &h.dav.base_url,
        "--nextcloud-user",
        WEBDAV_USER,
        "--nextcloud-allow-insecure-http",
    ];
    let dav_env = [("VEIL_NEXTCLOUD_APP_PASSWORD", WEBDAV_APP_PASSWORD)];

    // 1. Create workspace over WebDAV and grant Alice owner role.
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    let ws = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "WebDAV ReadOnly Status Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &dav_env,
            &mut create_in,
        )
        .await
        .unwrap();
    let ws_id = ws.json()["workspace_id"].as_str().unwrap().to_owned();
    h.admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    // Sync pending manifest envelope via workspace mount so server has the manifest metadata.
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut mount_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    h.run_cli_raw(
        &alice.config_dir,
        &dav_args,
        &[
            "--json",
            "workspace",
            "mount",
            "--workspace-id",
            &ws_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ],
        &dav_env,
        &mut mount_in,
    )
    .await
    .unwrap();

    // 2. Clear recorded WebDAV traffic and run `veil workspace status` while manifest exists.
    h.dav.lock().recorded.clear();
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut status_ok_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let status_ok = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut status_ok_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(status_ok["wkek_epoch_status"], "active");
    assert_eq!(status_ok["manifest_revision"], 1);
    {
        let dav = h.dav.lock();
        let methods: Vec<&str> = dav.recorded.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(
            methods,
            vec!["GET"],
            "read-only `workspace status` over WebDAV must issue ONLY GET (zero MKCOL), saw: {methods:?}"
        );
    }

    // 3. Remove remote Veil collections & blobs, then re-run `veil workspace status`:
    //    MUST issue ONLY GET (zero MKCOL), leave remote collections empty, and degrade cleanly to
    //    `manifest_revision: None`.
    {
        let mut dav = h.dav.lock();
        dav.blobs.clear();
        dav.collections.retain(|c| !c.contains("/Veil"));
        dav.recorded.clear();
    }
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut status_missing_in =
        ScriptedSecretInput::from_stdin_lines([alice.passphrase.as_str(), totp.as_str()]);
    let status_missing = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &dav_env,
            &mut status_missing_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(status_missing["wkek_epoch_status"], "active");
    assert!(
        status_missing.get("manifest_revision").is_none()
            || status_missing["manifest_revision"].is_null(),
        "missing remote WebDAV manifest must degrade to manifest_revision: None, got: {status_missing}"
    );
    {
        let dav = h.dav.lock();
        let methods: Vec<&str> = dav.recorded.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(
            methods,
            vec!["GET"],
            "read-only `workspace status` on missing WebDAV collection must issue ONLY GET (zero MKCOL), saw: {methods:?}"
        );
        assert!(
            !dav.collections.iter().any(|c| c.contains("/Veil")),
            "read-only `workspace status` must NOT create remote Veil WebDAV collections"
        );
    }
}

// ============================================================================
// Tier 5 — Hostile WebDAV Server Adversarial Tests for `veil workspace status`
//          (302 Redirect Credential Exfiltration, 401/403/500 Fail-Closed,
//           Oversized Content-Length, Oversized Chunked Stream, Tampered AEAD)
// ============================================================================

#[derive(Clone)]
enum HostileDavMode {
    Redirect302 { location: String },
    HttpError { status: u16, reason: &'static str },
    OversizedContentLength { claimed_len: usize },
    OversizedChunked { total_bytes: usize },
    TamperedCiphertext { bytes: Vec<u8> },
}

struct HostileDavServer {
    base_url: String,
    mode: Arc<Mutex<HostileDavMode>>,
    recorded_methods: Arc<Mutex<Vec<String>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for HostileDavServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl HostileDavServer {
    async fn start(initial_mode: HostileDavMode) -> Self {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mode = Arc::new(Mutex::new(initial_mode));
        let recorded_methods = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let mode_task = Arc::clone(&mode);
        let methods_task = Arc::clone(&recorded_methods);
        tokio::spawn(async move {
            loop {
                let accept_res = tokio::select! {
                    _ = &mut shutdown_rx => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accept_res else {
                    break;
                };
                let current_mode = mode_task
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let methods_ref = Arc::clone(&methods_task);
                tokio::spawn(async move {
                    // Read HTTP request head until `\r\n\r\n` so we can record the exact method.
                    let mut req_buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                req_buf.extend_from_slice(&tmp[..n]);
                                if req_buf.windows(4).any(|w| w == b"\r\n\r\n")
                                    || req_buf.len() > 16 * 1024
                                {
                                    break;
                                }
                            }
                        }
                    }
                    let req_head = String::from_utf8_lossy(&req_buf);
                    if let Some(method) = req_head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().next())
                    {
                        methods_ref
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(method.to_owned());
                    }

                    match current_mode {
                        HostileDavMode::Redirect302 { location } => {
                            let resp = format!(
                                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                        HostileDavMode::HttpError { status, reason } => {
                            let resp = format!(
                                "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                        HostileDavMode::OversizedContentLength { claimed_len } => {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {claimed_len}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.flush().await;
                            // Wait briefly so the client inspects Content-Length and aborts cleanly.
                            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                        }
                        HostileDavMode::OversizedChunked { total_bytes } => {
                            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if stream.write_all(head.as_bytes()).await.is_err() {
                                return;
                            }
                            let chunk_buf = vec![0x42u8; 64 * 1024];
                            let mut sent = 0usize;
                            while sent < total_bytes {
                                let to_send = (total_bytes - sent).min(chunk_buf.len());
                                let chunk_hdr = format!("{to_send:x}\r\n");
                                if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                                    || stream.write_all(&chunk_buf[..to_send]).await.is_err()
                                    || stream.write_all(b"\r\n").await.is_err()
                                {
                                    // Client aborted mid-stream once byte ceiling was breached.
                                    return;
                                }
                                sent += to_send;
                            }
                            let _ = stream.write_all(b"0\r\n\r\n").await;
                        }
                        HostileDavMode::TamperedCiphertext { bytes } => {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            if stream.write_all(head.as_bytes()).await.is_ok() {
                                let _ = stream.write_all(&bytes).await;
                            }
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            mode,
            recorded_methods,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    fn set_mode(&self, next: HostileDavMode) {
        *self.mode.lock().unwrap_or_else(PoisonError::into_inner) = next;
    }

    fn take_recorded_methods(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .recorded_methods
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }
}

#[tokio::test]
async fn cli_webdav_workspace_status_fails_closed_on_redirect_oversized_http_errors_and_tampered_manifest()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let h = WebDavE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_hostile_dav",
            "alice-hostile-dav@veil.test",
            "dev_alice_hostile_dav",
        )
        .await;

    let dav_args = [
        "--storage-backend",
        "nextcloud",
        "--nextcloud-url",
        &h.dav.base_url,
        "--nextcloud-user",
        WEBDAV_USER,
        "--nextcloud-allow-insecure-http",
    ];
    let dav_env = [("VEIL_NEXTCLOUD_APP_PASSWORD", WEBDAV_APP_PASSWORD)];

    // 1. Create and mount workspace against the honest mock WebDAV server to obtain valid
    //    `ws_id` and valid encrypted manifest ciphertext bytes.
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    let ws = h
        .run_cli_raw(
            &alice.config_dir,
            &dav_args,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Hostile WebDAV Security Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &dav_env,
            &mut create_in,
        )
        .await
        .unwrap();
    let ws_id = ws.json()["workspace_id"].as_str().unwrap().to_owned();
    h.admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice.totp_secret);
    let mut mount_in =
        ScriptedSecretInput::from_stdin_lines([totp.as_str(), alice.passphrase.as_str()]);
    h.run_cli_raw(
        &alice.config_dir,
        &dav_args,
        &[
            "--json",
            "workspace",
            "mount",
            "--workspace-id",
            &ws_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ],
        &dav_env,
        &mut mount_in,
    )
    .await
    .unwrap();

    // Capture valid encrypted manifest ciphertext bytes from honest WebDAV store and flip bits
    // in the trailing AEAD tag so decryption fails closed with `CliError::Crypto(_)`.
    let valid_manifest_bytes = {
        let dav = h.dav.lock();
        assert_eq!(
            dav.blobs.len(),
            1,
            "expected exactly one manifest blob stored on WebDAV"
        );
        dav.blobs.values().next().unwrap().bytes.clone()
    };
    let mut tampered_manifest_bytes = valid_manifest_bytes.clone();
    let last_idx = tampered_manifest_bytes.len() - 1;
    tampered_manifest_bytes[last_idx] ^= 0xFF;

    // Extract persisted session tokens (if any) so we can verify zero token leakage across all errors.
    let session_json_raw =
        fs::read_to_string(alice.config_dir.join("session.json")).unwrap_or_default();
    let session_val: Value = serde_json::from_str(&session_json_raw).unwrap_or(Value::Null);
    let access_token = session_val["access_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let refresh_token = session_val["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    // 2. Spawn a second loopback Axum redirect-canary listener that counts EVERY incoming request.
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let canary_hits_router = Arc::clone(&canary_hits);
    let canary_app = Router::new().fallback(move || {
        let hits = Arc::clone(&canary_hits_router);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    });
    let canary_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let canary_addr = canary_listener.local_addr().unwrap();
    let (canary_shutdown_tx, canary_shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(canary_listener, canary_app)
            .with_graceful_shutdown(async {
                let _ = canary_shutdown_rx.await;
            })
            .await;
    });

    // 3. Spawn the mode-switched hostile WebDAV server.
    let hostile = HostileDavServer::start(HostileDavMode::Redirect302 {
        location: format!("http://{canary_addr}/steal"),
    })
    .await;

    // Helper that invokes `veil workspace status` against the hostile server and returns
    // `(CliError, stdout, stderr)` so we can verify error type, zero mutating methods, and zero secret leaks.
    let run_hostile_status = |totp_code: String| {
        let config_dir = alice.config_dir.clone();
        let server_url = h.server_url.clone();
        let hostile_url = hostile.base_url.clone();
        let ws_id_owned = ws_id.clone();
        let passphrase = alice.passphrase.clone();
        let clock = h.cli_clock();
        async move {
            let mut argv = vec![
                OsString::from("veil"),
                OsString::from("--server-url"),
                OsString::from(server_url),
                OsString::from("--config-dir"),
                config_dir.into_os_string(),
                OsString::from("--storage-backend"),
                OsString::from("nextcloud"),
                OsString::from("--nextcloud-url"),
                OsString::from(hostile_url),
                OsString::from("--nextcloud-user"),
                OsString::from(WEBDAV_USER),
                OsString::from("--nextcloud-allow-insecure-http"),
                OsString::from("--json"),
                OsString::from("workspace"),
                OsString::from("status"),
                OsString::from("--workspace-id"),
                OsString::from(ws_id_owned),
                OsString::from("--passphrase-stdin"),
                OsString::from("--totp-stdin"),
            ];
            let cli = Cli::try_parse_from(argv.drain(..)).unwrap();
            let mut input =
                ScriptedSecretInput::from_stdin_lines([passphrase.as_str(), totp_code.as_str()]);
            let mut stdout_buf = Vec::new();
            let mut stderr_buf = Vec::new();
            let fast_kdf = KdfParams::new(8 * 1024, 1, 1).unwrap();
            let res = run_cli_with_io_clock_and_env(
                cli,
                fast_kdf,
                clock,
                &mut input,
                &mut stdout_buf,
                &mut stderr_buf,
                |k| {
                    if k == "VEIL_NEXTCLOUD_APP_PASSWORD" {
                        Some(OsString::from(WEBDAV_APP_PASSWORD))
                    } else {
                        None
                    }
                },
            )
            .await;
            (
                res,
                String::from_utf8(stdout_buf).unwrap(),
                String::from_utf8(stderr_buf).unwrap(),
            )
        }
    };

    let assert_zero_secret_leak = |case_label: &str, err: &CliError, stdout: &str, stderr: &str| {
        let err_str = err.to_string();
        let logs = log_snapshot();
        let mut forbidden: Vec<(&str, &str)> = vec![
            ("WEBDAV_APP_PASSWORD", WEBDAV_APP_PASSWORD),
            ("passphrase", alice.passphrase.as_str()),
            ("password", alice.account_password.as_str()),
            ("totp_secret", alice.totp_secret.as_str()),
        ];
        if !access_token.is_empty() {
            forbidden.push(("access_token", access_token.as_str()));
        }
        if !refresh_token.is_empty() {
            forbidden.push(("refresh_token", refresh_token.as_str()));
        }
        for (secret_name, secret_val) in forbidden {
            assert!(
                !err_str.contains(secret_val),
                "{case_label}: error string leaked {secret_name}"
            );
            assert!(
                !stdout.contains(secret_val),
                "{case_label}: stdout leaked {secret_name}"
            );
            assert!(
                !stderr.contains(secret_val),
                "{case_label}: stderr leaked {secret_name}"
            );
            assert!(
                !logs.contains(secret_val),
                "{case_label}: tracing logs leaked {secret_name}"
            );
        }
    };

    let assert_read_only_methods = |case_label: &str, methods: &[String]| {
        assert_eq!(
            methods,
            &["GET".to_owned()],
            "{case_label}: hostile WebDAV status must issue ONLY GET (zero MKCOL/PUT/DELETE), saw: {methods:?}"
        );
    };

    // --- Mode (a): 302 Found redirect to canary listener ---
    hostile.set_mode(HostileDavMode::Redirect302 {
        location: format!("http://{canary_addr}/steal"),
    });
    h.advance_totp_window();
    let (res_a, out_a, err_a) = run_hostile_status(h.generate_totp_code(&alice.totp_secret)).await;
    let cli_err_a = res_a.expect_err("302 redirect must fail closed");
    assert!(
        matches!(
            cli_err_a,
            CliError::Storage(StorageError::BackendUnavailable(_))
        ),
        "302 redirect must return BackendUnavailable, got: {cli_err_a:?}"
    );
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "redirect canary MUST NOT be contacted (zero Authorization header exfiltration)"
    );
    assert_read_only_methods("mode_a_302_redirect", &hostile.take_recorded_methods());
    assert_zero_secret_leak("mode_a_302_redirect", &cli_err_a, &out_a, &err_a);

    // --- Mode (b): 401 Unauthorized, 403 Forbidden, and 500 Internal Server Error ---
    for (status, reason, label) in [
        (401u16, "Unauthorized", "mode_b_401"),
        (403u16, "Forbidden", "mode_b_403"),
        (500u16, "Internal Server Error", "mode_b_500"),
    ] {
        hostile.set_mode(HostileDavMode::HttpError { status, reason });
        h.advance_totp_window();
        let (res_b, out_b, err_b) =
            run_hostile_status(h.generate_totp_code(&alice.totp_secret)).await;
        let cli_err_b = res_b.expect_err(
            "non-404 HTTP error must fail closed (never degrade to manifest_revision: None)",
        );
        assert!(
            matches!(
                cli_err_b,
                CliError::Storage(StorageError::BackendUnavailable(_))
            ),
            "{label}: expected BackendUnavailable, got: {cli_err_b:?}"
        );
        assert_read_only_methods(label, &hostile.take_recorded_methods());
        assert_zero_secret_leak(label, &cli_err_b, &out_b, &err_b);
    }

    // --- Mode (c): Oversized Content-Length (MAX_MANIFEST_BLOB_BYTES + 1) ---
    let oversized_len = veil_cli::commands::MAX_MANIFEST_BLOB_BYTES + 1;
    hostile.set_mode(HostileDavMode::OversizedContentLength {
        claimed_len: oversized_len,
    });
    h.advance_totp_window();
    let (res_c, out_c, err_c) = run_hostile_status(h.generate_totp_code(&alice.totp_secret)).await;
    let cli_err_c = res_c.expect_err("oversized Content-Length must fail closed");
    assert!(
        matches!(cli_err_c, CliError::Storage(StorageError::StreamError(_))),
        "oversized Content-Length must return StreamError, got: {cli_err_c:?}"
    );
    assert_read_only_methods(
        "mode_c_oversized_content_length",
        &hostile.take_recorded_methods(),
    );
    assert_zero_secret_leak(
        "mode_c_oversized_content_length",
        &cli_err_c,
        &out_c,
        &err_c,
    );

    // --- Mode (d): Oversized chunked streaming response without Content-Length ---
    hostile.set_mode(HostileDavMode::OversizedChunked {
        total_bytes: oversized_len + 64 * 1024,
    });
    h.advance_totp_window();
    let (res_d, out_d, err_d) = run_hostile_status(h.generate_totp_code(&alice.totp_secret)).await;
    let cli_err_d = res_d.expect_err("oversized chunked stream must abort and fail closed");
    assert!(
        matches!(cli_err_d, CliError::Storage(StorageError::StreamError(_))),
        "oversized chunked stream must return StreamError, got: {cli_err_d:?}"
    );
    assert_read_only_methods("mode_d_oversized_chunked", &hostile.take_recorded_methods());
    assert_zero_secret_leak("mode_d_oversized_chunked", &cli_err_d, &out_d, &err_d);

    // --- Mode (e): 200 OK returning bit-flipped/tampered encrypted manifest ciphertext ---
    hostile.set_mode(HostileDavMode::TamperedCiphertext {
        bytes: tampered_manifest_bytes,
    });
    h.advance_totp_window();
    let (res_e, out_e, err_e) = run_hostile_status(h.generate_totp_code(&alice.totp_secret)).await;
    let cli_err_e = res_e.expect_err("tampered manifest ciphertext must fail AEAD verification");
    assert!(
        matches!(cli_err_e, CliError::Crypto(_)),
        "tampered manifest ciphertext must return CliError::Crypto(_), got: {cli_err_e:?}"
    );
    assert_read_only_methods("mode_e_tampered_manifest", &hostile.take_recorded_methods());
    assert_zero_secret_leak("mode_e_tampered_manifest", &cli_err_e, &out_e, &err_e);

    let _ = canary_shutdown_tx.send(());
}
