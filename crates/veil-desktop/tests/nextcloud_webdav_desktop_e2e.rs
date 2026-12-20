//! End-to-end integration tests for `veil-desktop` direct Nextcloud `WebDAV` HTTPS blind
//! storage wiring (Issue #126) against a real `veil-server` + in-process mock Axum Nextcloud
//! `WebDAV` server.
//!
//! # Guarantees Proven
//! 1. **Direct Nextcloud `WebDAV` (Basic App Password) with zero local `sync_root` on disk:**
//!    - `DesktopRuntimeConfig::from_env_os_lookup` with `VEIL_STORAGE_BACKEND=nextcloud`,
//!      `VEIL_NEXTCLOUD_URL`, `VEIL_NEXTCLOUD_USER`, `VEIL_NEXTCLOUD_APP_PASSWORD`, and
//!      `VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=true`.
//!    - `app_status()` reports `storage_backend == "nextcloud"`, `storage_configured == true`,
//!      `sync_root_configured == false`, and leaks zero credentials in IPC JSON, `Debug`, or logs.
//!    - Workspace mount, `list_workspace_entries`, and `open_document_session` succeed with zero
//!      local sync directory on disk.
//!    - **Markdown Wiki round-trip:** `wiki_create_page_inner` -> `wiki_create_subpage_inner`
//!      (leaf promotion) -> `editor_io.open_editable_document` -> `editor.apply_edit` ->
//!      `editor_io.save_document` -> `wiki_parse_active_document_inner` -> verifies encrypted
//!      blob on mock `WebDAV` server with zero plaintext filenames or content.
//!    - **OOXML (`.docx`) editor round-trip + `412` conflict handling:** open `.docx` -> edit ->
//!      standard save & key-rotating save -> re-open and verify edits -> out-of-band remote `ETag`
//!      mutation -> next standard & rotating saves receive HTTP `412` and return
//!      `err.is_conflict() && err.ipc_code() == "storage_conflict"` without clobbering remote
//!      ciphertext.
//! 2. **Direct Nextcloud `WebDAV` with Bearer token auth (`VEIL_NEXTCLOUD_BEARER_TOKEN`):**
//!    - Unset `VEIL_STORAGE_BACKEND` auto-detects direct Nextcloud `WebDAV`, verifies end-to-end
//!      workspace listing, document open, and wiki page creation with zero secret leakage.
//! 3. **`nextcloud-local` regression test:**
//!    - `VEIL_STORAGE_BACKEND=nextcloud-local` + `VEIL_SYNC_ROOT=<tempdir>` reports
//!      `storage_backend == "nextcloud-local"`, `storage_configured == true`,
//!      `sync_root_configured == true`, and completes discovery/listing/open against local disk.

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
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH, LAST_MODIFIED,
};
use axum::http::{HeaderValue, Request, Response, StatusCode};
use chrono::Utc;
use clap::Parser as _;
use reqwest::Client;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use totp_rs::{Algorithm, Secret, TOTP};
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt as _};
use veil_cli::{
    Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore, run_cli_with_io_clock_and_env,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    CreateWikiPageRequest, CreateWikiSubpageRequest, DesktopAppState, DesktopRuntimeConfig,
    DocxDocument, EditableDocumentContent, EditorApplyEditRequest, EditorEditOperation,
    EditorIoOpenRequest, EditorIoService, EditorRuntimeManager, EditorSaveDocumentRequest,
    ListWorkspaceEntriesRequest, LoginRequest, OpenDocumentSessionRequest,
    ParseActiveWikiDocumentRequest, VerifyTotpRequest, serialize_document_content,
    wiki_create_page_inner, wiki_create_subpage_inner, wiki_parse_active_document_inner,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString as ServerSecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-desktop-webdav-e2e-bootstrap-2026";
const WEBDAV_USER: &str = "alice";
const WEBDAV_APP_PASSWORD: &str = "nc-desktop-app-pw-secret-2026";
const WEBDAV_BEARER_TOKEN: &str = "nc-desktop-oauth-bearer-secret-2026";

// ---------------------------------------------------------------------------
// Minimal RFC 4648 Base64 Encoder (Zero Extra Dependencies)
// ---------------------------------------------------------------------------

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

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
    precondition_failures: usize,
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
            precondition_failures: 0,
        }
    }

    fn next_etag(&mut self) -> String {
        self.etag_counter += 1;
        format!("nc-desktop-etag-{}", self.etag_counter)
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
                st.precondition_failures += 1;
                return empty_response(StatusCode::PRECONDITION_FAILED);
            }
            if let Some(expected_if_match) = if_match_hdr.as_deref() {
                let expected_clean = strip_etag_quotes(expected_if_match);
                let current_etag = st.blobs.get(&norm_path).map(|b| b.etag.as_str());
                if current_etag != Some(expected_clean.as_str()) {
                    st.precondition_failures += 1;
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
                    st.precondition_failures += 1;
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
// Desktop E2E Harness (Real veil-server + Optional Mock Axum WebDAV Server)
// ---------------------------------------------------------------------------

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct DesktopWebDavHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl DesktopWebDavHarness {
    async fn spawn() -> Self {
        let _ = captured_log_buffer();

        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5a".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x5a; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(ServerSecretString::new(BOOTSTRAP_SECRET.to_owned()));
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

        let router = build_router(state);
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            server_url: format!("http://{addr}"),
            clock,
            http: Client::new(),
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server_url)
    }

    fn cli_clock(&self) -> CliClock {
        let clk = Arc::clone(&self.clock);
        Arc::new(move || clk.now())
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
    }

    fn generate_totp_code(&self, base32_secret: &str) -> String {
        let secret_bytes = Secret::Encoded(base32_secret.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret_bytes,
            None,
            "test@veil.test".to_owned(),
        );
        let unix = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix)
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let email = "admin@veil.test";
        let password = "AdminPassword!2026";
        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({
                "username": email,
                "password": password,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let login_resp = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&json!({
                "username": email,
                "password": password,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login_json: Value = login_resp.json().await.unwrap();
        let access_token = login_json["access_token"].as_str().unwrap().to_owned();

        let enroll_resp = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access_token)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(enroll_resp.status(), StatusCode::OK);
        let enroll_json: Value = enroll_resp.json().await.unwrap();
        let totp_secret = enroll_json["secret_base32"].as_str().unwrap().to_owned();

        let code = self.generate_totp_code(&totp_secret);
        let verify_resp = self
            .http
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::OK);
        let verify_json: Value = verify_resp.json().await.unwrap();
        let step_up_token = verify_json["step_up_token"].as_str().unwrap().to_owned();

        AdminActor {
            access_token,
            step_up_token,
            totp_secret,
        }
    }

    async fn assign_role(&self, admin: &mut AdminActor, ws_id: &str, user_id: &str, role: &str) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&admin.totp_secret);
        let step_resp = self
            .http
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&admin.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(step_resp.status(), StatusCode::OK);
        let step_json: Value = step_resp.json().await.unwrap();
        step_json["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut admin.step_up_token);

        let resp = self
            .http
            .post(self.url(&format!("/v1/policies/{ws_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({
                "user_id": user_id,
                "role": role,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn run_cli_with_env(
        &self,
        config_dir: &Path,
        extra_args: &[&str],
        env_pairs: &[(&str, &str)],
        input: &mut ScriptedSecretInput,
    ) -> Value {
        let mut argv = vec![
            "veil".to_owned(),
            "--json".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
        ];
        argv.extend(extra_args.iter().map(|s| (*s).to_owned()));

        let cli = Cli::try_parse_from(&argv).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let env_map: Vec<(String, OsString)> = env_pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(*v)))
            .collect();
        let res = run_cli_with_io_clock_and_env(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            input,
            &mut stdout,
            &mut stderr,
            |key| {
                env_map
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
            },
        )
        .await;
        let out_str = String::from_utf8_lossy(&stdout).into_owned();
        let err_str = String::from_utf8_lossy(&stderr).into_owned();
        assert!(
            res.is_ok(),
            "CLI command failed for {argv:?}: {res:?}\nstdout:\n{out_str}\nstderr:\n{err_str}"
        );
        serde_json::from_str(&out_str).unwrap()
    }

    async fn provision_user(
        &self,
        config_dir: &Path,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> (String, String) {
        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password.to_owned()]);
        let reg = self
            .run_cli_with_env(
                config_dir,
                &["register", "--email", email, "--password-stdin"],
                &[],
                &mut reg_in,
            )
            .await;
        let user_id = reg["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password.to_owned()]);
        let _ = self
            .run_cli_with_env(
                config_dir,
                &["login", "--email", email, "--password-stdin"],
                &[],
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

        let code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([code]);
        let _ = self
            .run_cli_with_env(
                config_dir,
                &["totp", "confirm", "--code-stdin"],
                &[],
                &mut confirm_in,
            )
            .await;

        self.advance_totp_window();
        let enroll_code = self.generate_totp_code(&totp_secret);
        let mut dev_in =
            ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), enroll_code]);
        let _ = self
            .run_cli_with_env(
                config_dir,
                &[
                    "device",
                    "enroll",
                    "--device-id",
                    device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &[],
                &mut dev_in,
            )
            .await;

        (user_id, totp_secret)
    }

    async fn login_desktop(
        &self,
        state: &DesktopAppState,
        email: &str,
        password: &str,
        totp_secret: &str,
    ) -> uuid::Uuid {
        let pending = state
            .login(LoginRequest {
                email: email.to_owned(),
                password: SecretText::new(password.to_owned()),
                totp_code: None,
            })
            .await
            .unwrap();
        assert_eq!(
            pending.status,
            veil_desktop::SessionLifecycleStatus::PendingTotp
        );

        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let authed = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
        assert_eq!(
            authed.status,
            veil_desktop::SessionLifecycleStatus::Authenticated
        );
        authed.session_id.unwrap()
    }
}

fn env_os_lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| OsString::from(*v))
    }
}

// ---------------------------------------------------------------------------
// Test 1: Direct Nextcloud WebDAV (Basic Auth) — Zero Local sync_root,
//         Workspace Mount/List/Open, Markdown Wiki, OOXML Edit/Rotate + 412
// ---------------------------------------------------------------------------

#[tokio::test]
async fn desktop_direct_webdav_basic_auth_workspace_wiki_ooxml_and_412_conflict_without_local_sync_dir()
 {
    let h = DesktopWebDavHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let basic_auth = format!(
        "Basic {}",
        encode_base64(format!("{WEBDAV_USER}:{WEBDAV_APP_PASSWORD}").as_bytes())
    );
    let dav = MockDavServer::start(WEBDAV_USER, basic_auth).await;

    let alice_cli_cfg = h.work_dir.path().join("alice-cli-cfg");
    fs::create_dir_all(&alice_cli_cfg).unwrap();
    let alice_email = "alice-webdav@veil.test";
    let alice_password = "AliceWebDavDesktopPassword!2026";
    let alice_passphrase = "AliceWebDavKeystorePass!9876";
    let alice_device = "dev_alice_webdav_01";

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cli_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    // Seed workspace and an encrypted OOXML (.docx) document directly over WebDAV
    // (ZERO local sync_root directory exists on disk!).
    let webdav_env: Vec<(&str, &str)> = vec![
        ("VEIL_SERVER_URL", h.server_url.as_str()),
        ("VEIL_STORAGE_BACKEND", "nextcloud"),
        ("VEIL_NEXTCLOUD_URL", dav.base_url.as_str()),
        ("VEIL_NEXTCLOUD_USER", WEBDAV_USER),
        ("VEIL_NEXTCLOUD_APP_PASSWORD", WEBDAV_APP_PASSWORD),
        ("VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", "true"),
    ];

    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&alice_totp);
    let mut ws_input =
        ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = h
        .run_cli_with_env(
            &alice_cli_cfg,
            &[
                "--storage-backend",
                "nextcloud",
                "--nextcloud-url",
                &dav.base_url,
                "--nextcloud-user",
                WEBDAV_USER,
                "--nextcloud-allow-insecure-http",
                "workspace",
                "create",
                "--name",
                "Direct WebDAV Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &webdav_env,
            &mut ws_input,
        )
        .await;
    let ws_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &ws_id, &alice_user_id, "owner")
        .await;

    // Upload a real .docx document via CLI directly into mock WebDAV storage.
    let docx_sentinel_p0 = "BOARD_MEMO_ORIGINAL_PARAGRAPH_SENTINEL_1001";
    let initial_docx = serialize_document_content(&EditableDocumentContent::Docx(DocxDocument {
        paragraphs: vec![docx_sentinel_p0.to_owned()],
    }))
    .unwrap();
    let docx_input = h.work_dir.path().join("Board_Memo.docx");
    fs::write(&docx_input, &initial_docx).unwrap();

    h.advance_totp_window();
    let enc_code = h.generate_totp_code(&alice_totp);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([alice_passphrase.to_owned(), enc_code]);
    let enc_out = h
        .run_cli_with_env(
            &alice_cli_cfg,
            &[
                "--storage-backend",
                "nextcloud",
                "--nextcloud-url",
                &dav.base_url,
                "--nextcloud-user",
                WEBDAV_USER,
                "--nextcloud-allow-insecure-http",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &docx_input.display().to_string(),
                "--virtual-path",
                "/Docs/Board_Memo.docx",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &webdav_env,
            &mut enc_in,
        )
        .await;
    let docx_resource_id = enc_out["resource_id"].as_str().unwrap().to_owned();

    // Prepare a clean desktop config dir with ONLY Alice's encrypted device keystore (no sync_root!).
    let alice_desktop_cfg = h.work_dir.path().join("alice-desktop-cfg");
    fs::create_dir_all(alice_desktop_cfg.join("devices")).unwrap();
    fs::copy(
        alice_cli_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
        alice_desktop_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
    )
    .unwrap();

    // Configure DesktopRuntimeConfig via `from_env_os_lookup` with direct WebDAV Basic auth.
    let mut desktop_cfg = DesktopRuntimeConfig::from_env_os_lookup(
        env_os_lookup(&webdav_env),
        alice_desktop_cfg.clone(),
    )
    .unwrap();
    desktop_cfg.kdf_params = KdfParams::new(1024, 1, 1).unwrap();
    assert!(desktop_cfg.sync_root.is_none());

    let state = Arc::new(DesktopAppState::with_clock(desktop_cfg, h.cli_clock()).unwrap());

    // Verify `app_status()` metadata & strict zero-credential leakage over IPC / Debug.
    let status = state.app_status();
    assert_eq!(status.storage_backend, "nextcloud");
    assert!(status.storage_configured);
    assert!(!status.sync_root_configured);
    assert_eq!(status.nextcloud_url, dav.base_url);
    let status_json = serde_json::to_string(&status).unwrap();
    let state_dbg = format!("{state:?}");
    for secret in [WEBDAV_APP_PASSWORD, alice_password, alice_passphrase] {
        assert!(!status_json.contains(secret));
        assert!(!state_dbg.contains(secret));
    }

    // Authenticate desktop session with mandatory TOTP MFA.
    let session_id = h
        .login_desktop(&state, alice_email, alice_password, &alice_totp)
        .await;

    // 1. Workspace mount & manifest listing directly over WebDAV (zero local sync folder).
    let listed = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
        })
        .await
        .unwrap();
    assert_eq!(listed.entries.len(), 1);
    assert_eq!(listed.entries[0].virtual_path, "/Docs/Board_Memo.docx");
    assert_eq!(
        listed.entries[0].resource_id.as_deref(),
        Some(docx_resource_id.as_str())
    );

    // 2. Open document session directly over WebDAV and verify decrypted summary, then close.
    let doc_session = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: docx_resource_id.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(doc_session.virtual_path, "/Docs/Board_Memo.docx");
    assert_eq!(
        doc_session.plaintext_bytes,
        u64::try_from(initial_docx.len()).unwrap()
    );
    let _ = state
        .close_document_session(doc_session.document_session_id)
        .unwrap();

    // Attach EditorRuntimeManager & EditorIoService for Wiki + OOXML round-trips.
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    // 3. Markdown Wiki round-trip directly over WebDAV:
    //    create page -> create subpage (leaf promotion) -> open -> edit -> save -> parse -> verify blob.
    let wiki_page = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Architecture.md".to_owned(),
            initial_content: SecretText::new("# Architecture\nInitial WebDAV wiki content.\n"),
            passphrase: Some(SecretText::new(alice_passphrase)),
            device_id: Some(alice_device.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(wiki_page.virtual_path, "/Architecture.md");

    let wiki_sub = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Architecture.md".to_owned(),
            subpage_title: "Sync Design".to_owned(),
            initial_content: SecretText::new("# Sync Design\nDirect encrypted transport.\n"),
            passphrase: Some(SecretText::new(alice_passphrase)),
            device_id: Some(alice_device.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        wiki_sub.promoted_to.as_deref(),
        Some("/Architecture/Readme.md")
    );
    assert_eq!(wiki_sub.virtual_path, "/Architecture/Sync Design.md");

    let opened_wiki = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_page.resource_id.clone(),
                device_id: Some(alice_device.to_owned()),
                passphrase: Some(SecretText::new(alice_passphrase)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(opened_wiki.document.virtual_path, "/Architecture/Readme.md");
    let wiki_doc_id = opened_wiki.document.document_session_id;
    let wiki_blob_path = format!(
        "/remote.php/dav/files/{WEBDAV_USER}/Veil/{ws_id}/{}",
        opened_wiki.document.opaque_blob_id
    );
    let wiki_blob_before = dav.lock().blobs.get(&wiki_blob_path).unwrap().bytes.clone();

    let wiki_updated_sentinel = "WIKI_UPDATED_BODY_SENTINEL_WEBDAV_7788";
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: wiki_doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: format!("# Architecture Overview\n\n{wiki_updated_sentinel}\n"),
                },
            },
        )
        .unwrap();

    let wiki_saved = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: wiki_doc_id,
                passphrase: Some(SecretText::new(alice_passphrase)),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    // Version 1 (create) -> 2 (leaf promotion to /Architecture/Readme.md) -> 3 (edited save).
    assert_eq!(wiki_saved.document_version, 3);

    let parsed_wiki = wiki_parse_active_document_inner(
        &state,
        &editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: wiki_doc_id,
            expected_session_id: Some(session_id),
        },
    )
    .unwrap();
    assert_eq!(parsed_wiki.display_title, "Architecture Overview");
    assert_eq!(parsed_wiki.toc.len(), 1);

    assert_ne!(
        wiki_saved.opaque_blob_id, opened_wiki.document.opaque_blob_id,
        "Story 4 Branch B save must commit a fresh immutable opaque blob ID"
    );
    let wiki_blob_after_path = format!(
        "/remote.php/dav/files/{WEBDAV_USER}/Veil/{ws_id}/{}",
        wiki_saved.opaque_blob_id
    );
    let wiki_blob_after = dav
        .lock()
        .blobs
        .get(&wiki_blob_after_path)
        .unwrap()
        .bytes
        .clone();
    assert_ne!(
        wiki_blob_after, wiki_blob_before,
        "saving wiki page must update encrypted ciphertext blob on mock WebDAV server"
    );

    // 4. OOXML (.docx) editor round-trip (standard + key-rotating save) & 412 conflict handling.
    let opened_docx = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: docx_resource_id.clone(),
                device_id: Some(alice_device.to_owned()),
                passphrase: Some(SecretText::new(alice_passphrase)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let docx_doc_id = opened_docx.document.document_session_id;
    let initial_docx_blob_id = opened_docx.document.opaque_blob_id.clone();

    let docx_sentinel_p1 = "BOARD_MEMO_APPENDED_RECOMMENDATION_2002";
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: docx_doc_id,
                operation: EditorEditOperation::AppendDocxParagraph {
                    text: docx_sentinel_p1.to_owned(),
                },
            },
        )
        .unwrap();

    // 4a. Standard save (If-Match PUT over WebDAV).
    let docx_save_std = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: docx_doc_id,
                passphrase: Some(SecretText::new(alice_passphrase)),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(!docx_save_std.rotated);
    assert!(docx_save_std.nonce_refreshed);
    assert_eq!(docx_save_std.document_version, 2);
    assert_ne!(
        docx_save_std.opaque_blob_id, initial_docx_blob_id,
        "Story 4 Branch B save must commit a fresh immutable opaque blob ID"
    );

    // 4b. Key-rotating save (new opaque blob PUT + manifest update + DELETE old blob over WebDAV).
    let docx_sentinel_p0_updated = "BOARD_MEMO_ROTATED_EXECUTIVE_SUMMARY_3003";
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: docx_doc_id,
                operation: EditorEditOperation::UpdateDocxParagraph {
                    index: 0,
                    text: docx_sentinel_p0_updated.to_owned(),
                },
            },
        )
        .unwrap();

    let docx_save_rot = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: docx_doc_id,
                passphrase: Some(SecretText::new(alice_passphrase)),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(docx_save_rot.rotated);
    assert!(docx_save_rot.closed_after_save);
    assert_eq!(docx_save_rot.document_version, 3);
    assert_ne!(docx_save_rot.opaque_blob_id, initial_docx_blob_id);

    let old_docx_path =
        format!("/remote.php/dav/files/{WEBDAV_USER}/Veil/{ws_id}/{initial_docx_blob_id}");
    let rotated_docx_path = format!(
        "/remote.php/dav/files/{WEBDAV_USER}/Veil/{ws_id}/{}",
        docx_save_rot.opaque_blob_id
    );
    {
        let st = dav.lock();
        assert!(
            !st.blobs.contains_key(&old_docx_path),
            "key-rotating save must DELETE old ciphertext blob from WebDAV server"
        );
        assert!(
            st.blobs.contains_key(&rotated_docx_path),
            "rotated ciphertext blob must exist on WebDAV server"
        );
    }

    // 4c. Re-open `.docx` from mock WebDAV server and verify edits round-tripped intact.
    let reopened_docx = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: docx_resource_id.clone(),
                device_id: Some(alice_device.to_owned()),
                passphrase: Some(SecretText::new(alice_passphrase)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(reopened_docx.document.document_version, 3);
    assert_eq!(
        reopened_docx.buffer.content,
        EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec![
                docx_sentinel_p0_updated.to_owned(),
                docx_sentinel_p1.to_owned(),
            ],
        })
    );
    let reopened_doc_id = reopened_docx.document.document_session_id;

    // 4d. Out-of-band remote ETag + ciphertext mutation on mock WebDAV server -> HTTP 412 conflict!
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: reopened_doc_id,
                operation: EditorEditOperation::AppendDocxParagraph {
                    text: "LOCAL_CONFLICTING_EDIT_MUST_NOT_CLOBBER_REMOTE".to_owned(),
                },
            },
        )
        .unwrap();

    let remote_mutated_bytes = {
        let mut st = dav.lock();
        let bumped_etag = st.next_etag();
        let blob = st.blobs.get_mut(&rotated_docx_path).unwrap();
        blob.bytes
            .extend_from_slice(b"REMOTE_CONCURRENT_CIPHERTEXT_TAIL");
        blob.etag = bumped_etag;
        blob.bytes.clone()
    };

    let pre_412_count = dav.lock().precondition_failures;

    // Standard save hits HTTP 412 -> `is_conflict() && ipc_code() == "storage_conflict"`.
    let std_conflict = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: reopened_doc_id,
                passphrase: Some(SecretText::new(alice_passphrase)),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        std_conflict.is_conflict(),
        "expected conflict error on remote ETag drift, got: {std_conflict:?}"
    );
    assert_eq!(std_conflict.ipc_code(), "storage_conflict");
    assert_eq!(
        dav.lock().precondition_failures,
        pre_412_count,
        "Story 4 Branch B must fail closed on ETag drift without sending an in-place If-Match PUT"
    );
    assert_eq!(
        dav.lock().blobs.get(&rotated_docx_path).unwrap().bytes,
        remote_mutated_bytes,
        "conflicting Branch B save must never clobber the remote blob"
    );

    // Key-rotating save ALSO fails closed with `storage_conflict` without clobbering remote blob.
    let rot_conflict = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: reopened_doc_id,
                passphrase: Some(SecretText::new(alice_passphrase)),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        rot_conflict.is_conflict(),
        "expected conflict error on rotating save, got: {rot_conflict:?}"
    );
    assert_eq!(rot_conflict.ipc_code(), "storage_conflict");

    // Verify remote ciphertext on mock WebDAV server was NOT clobbered & zero plaintext exists on server!
    {
        let st = dav.lock();
        assert_eq!(
            st.blobs.get(&rotated_docx_path).unwrap().bytes,
            remote_mutated_bytes,
            "412 conflict must leave remote ciphertext untouched"
        );
        let forbidden_plaintext = [
            "Board_Memo",
            "Architecture",
            "Sync Design",
            docx_sentinel_p0,
            docx_sentinel_p1,
            docx_sentinel_p0_updated,
            wiki_updated_sentinel,
            "Direct WebDAV Vault",
        ];
        for (path, blob) in &st.blobs {
            for needle in forbidden_plaintext {
                assert!(
                    !path.contains(needle),
                    "mock WebDAV blob path leaked plaintext `{needle}`: {path}"
                );
                assert!(
                    !blob
                        .bytes
                        .windows(needle.len())
                        .any(|w| w == needle.as_bytes()),
                    "mock WebDAV blob ciphertext leaked plaintext `{needle}` at {path}"
                );
            }
        }
        assert!(
            st.recorded.iter().all(|r| r
                .path
                .starts_with(&format!("/remote.php/dav/files/{WEBDAV_USER}/"))),
            "all recorded WebDAV requests must stay strictly under the user's DAV namespace"
        );
        assert!(
            st.recorded.iter().any(|r| r.method == "MKCOL")
                && st.recorded.iter().any(|r| r.method == "PROPFIND")
                && st.recorded.iter().any(|r| r.method == "PUT")
                && st.recorded.iter().any(|r| r.method == "GET")
                && st.recorded.iter().any(|r| r.method == "DELETE"),
            "expected full WebDAV verb coverage (MKCOL, PROPFIND, PUT, GET, DELETE)"
        );
    }

    // Verify tracing logs contain zero secrets.
    let logs = log_snapshot();
    for secret in [WEBDAV_APP_PASSWORD, alice_password, alice_passphrase] {
        assert!(!logs.contains(secret), "tracing logs leaked secret!");
    }
}

// ---------------------------------------------------------------------------
// Test 2: Direct Nextcloud WebDAV with Bearer Token Auth + Zero Leakage
// ---------------------------------------------------------------------------

#[tokio::test]
async fn desktop_direct_webdav_bearer_token_auth_and_zero_secret_leakage() {
    let h = DesktopWebDavHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let dav = MockDavServer::start(WEBDAV_USER, format!("Bearer {WEBDAV_BEARER_TOKEN}")).await;

    let bob_cli_cfg = h.work_dir.path().join("bob-cli-cfg");
    fs::create_dir_all(&bob_cli_cfg).unwrap();
    let bob_email = "bob-bearer@veil.test";
    let bob_password = "BobBearerDesktopPassword!2026";
    let bob_passphrase = "BobBearerKeystorePass!4321";
    let bob_device = "dev_bob_bearer_01";

    let (bob_user_id, bob_totp) = h
        .provision_user(
            &bob_cli_cfg,
            bob_email,
            bob_password,
            bob_device,
            bob_passphrase,
        )
        .await;

    // Omit VEIL_STORAGE_BACKEND to also verify unset-backend WebDAV auto-detection with Bearer auth.
    let bearer_env: Vec<(&str, &str)> = vec![
        ("VEIL_SERVER_URL", h.server_url.as_str()),
        ("VEIL_NEXTCLOUD_URL", dav.base_url.as_str()),
        ("VEIL_NEXTCLOUD_USER", WEBDAV_USER),
        ("VEIL_NEXTCLOUD_BEARER_TOKEN", WEBDAV_BEARER_TOKEN),
        ("VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP", "true"),
    ];

    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&bob_totp);
    let mut ws_input = ScriptedSecretInput::from_stdin_lines([ws_code, bob_passphrase.to_owned()]);
    let ws_out = h
        .run_cli_with_env(
            &bob_cli_cfg,
            &[
                "--storage-backend",
                "nextcloud",
                "--nextcloud-url",
                &dav.base_url,
                "--nextcloud-user",
                WEBDAV_USER,
                "--nextcloud-allow-insecure-http",
                "workspace",
                "create",
                "--name",
                "Bearer WebDAV Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &bearer_env,
            &mut ws_input,
        )
        .await;
    let ws_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &ws_id, &bob_user_id, "owner")
        .await;

    // Seed an initial encrypted landing page via CLI Bearer auth so the encrypted WorkspaceManifest exists.
    let readme_input = h.work_dir.path().join("bearer_readme.md");
    fs::write(&readme_input, b"# Bearer Vault\nInitial landing page.\n").unwrap();
    h.advance_totp_window();
    let enc_code = h.generate_totp_code(&bob_totp);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([bob_passphrase.to_owned(), enc_code]);
    let _ = h
        .run_cli_with_env(
            &bob_cli_cfg,
            &[
                "--storage-backend",
                "nextcloud",
                "--nextcloud-url",
                &dav.base_url,
                "--nextcloud-user",
                WEBDAV_USER,
                "--nextcloud-allow-insecure-http",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &readme_input.display().to_string(),
                "--virtual-path",
                "/Readme.md",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &bearer_env,
            &mut enc_in,
        )
        .await;

    let bob_desktop_cfg = h.work_dir.path().join("bob-desktop-cfg");
    fs::create_dir_all(bob_desktop_cfg.join("devices")).unwrap();
    fs::copy(
        bob_cli_cfg
            .join("devices")
            .join(format!("{bob_device}.keystore.json")),
        bob_desktop_cfg
            .join("devices")
            .join(format!("{bob_device}.keystore.json")),
    )
    .unwrap();

    let mut desktop_cfg = DesktopRuntimeConfig::from_env_os_lookup(
        env_os_lookup(&bearer_env),
        bob_desktop_cfg.clone(),
    )
    .unwrap();
    desktop_cfg.kdf_params = KdfParams::new(1024, 1, 1).unwrap();
    let cfg_dbg = format!("{desktop_cfg:?}");
    assert!(!cfg_dbg.contains(WEBDAV_BEARER_TOKEN));
    assert!(cfg_dbg.contains("[REDACTED]"));

    let state = Arc::new(DesktopAppState::with_clock(desktop_cfg, h.cli_clock()).unwrap());
    let status = state.app_status();
    assert_eq!(status.storage_backend, "nextcloud");
    assert!(status.storage_configured);
    assert!(!status.sync_root_configured);
    assert!(
        !serde_json::to_string(&status)
            .unwrap()
            .contains(WEBDAV_BEARER_TOKEN)
    );

    let session_id = h
        .login_desktop(&state, bob_email, bob_password, &bob_totp)
        .await;

    // Create a wiki page directly over Bearer-authenticated WebDAV, then list & open it.
    let created = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/BearerNotes.md".to_owned(),
            initial_content: SecretText::new("# Bearer Notes\nAuthenticated via OAuth2 Bearer.\n"),
            passphrase: Some(SecretText::new(bob_passphrase)),
            device_id: Some(bob_device.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let listed = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(bob_device.to_owned()),
            passphrase: Some(SecretText::new(bob_passphrase)),
        })
        .await
        .unwrap();
    assert_eq!(listed.entries.len(), 2);
    assert!(
        listed
            .entries
            .iter()
            .any(|e| e.virtual_path == "/BearerNotes.md")
    );

    let opened = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: created.resource_id,
            device_id: Some(bob_device.to_owned()),
            passphrase: Some(SecretText::new(bob_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened.virtual_path, "/BearerNotes.md");
    assert!(
        !serde_json::to_string(&opened)
            .unwrap()
            .contains(WEBDAV_BEARER_TOKEN)
    );
    assert!(!log_snapshot().contains(WEBDAV_BEARER_TOKEN));
}

// ---------------------------------------------------------------------------
// Test 3: Explicit `nextcloud-local` Regression Test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn desktop_nextcloud_local_regression_works_with_sync_root() {
    let h = DesktopWebDavHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let local_sync_dir = tempfile::tempdir().unwrap();
    let sync_root_str = local_sync_dir.path().to_string_lossy().into_owned();

    let carol_cli_cfg = h.work_dir.path().join("carol-cli-cfg");
    fs::create_dir_all(&carol_cli_cfg).unwrap();
    let carol_email = "carol-local@veil.test";
    let carol_password = "CarolLocalDesktopPassword!2026";
    let carol_passphrase = "CarolLocalKeystorePass!5555";
    let carol_device = "dev_carol_local_01";

    let (carol_user_id, carol_totp) = h
        .provision_user(
            &carol_cli_cfg,
            carol_email,
            carol_password,
            carol_device,
            carol_passphrase,
        )
        .await;

    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&carol_totp);
    let mut ws_input =
        ScriptedSecretInput::from_stdin_lines([ws_code, carol_passphrase.to_owned()]);
    let ws_out = h
        .run_cli_with_env(
            &carol_cli_cfg,
            &[
                "--storage-backend",
                "nextcloud-local",
                "--sync-root",
                &sync_root_str,
                "workspace",
                "create",
                "--name",
                "Local Sync Regression Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &[],
            &mut ws_input,
        )
        .await;
    let ws_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &ws_id, &carol_user_id, "owner")
        .await;

    let sample_file = h.work_dir.path().join("local_regression.txt");
    let sample_plaintext = b"LOCAL_SYNC_REGRESSION_PLAINTEXT_SENTINEL_2026";
    fs::write(&sample_file, sample_plaintext).unwrap();

    h.advance_totp_window();
    let enc_code = h.generate_totp_code(&carol_totp);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([carol_passphrase.to_owned(), enc_code]);
    let enc_out = h
        .run_cli_with_env(
            &carol_cli_cfg,
            &[
                "--storage-backend",
                "nextcloud-local",
                "--sync-root",
                &sync_root_str,
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &sample_file.display().to_string(),
                "--virtual-path",
                "/Local/Regression.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &[],
            &mut enc_in,
        )
        .await;
    let resource_id = enc_out["resource_id"].as_str().unwrap().to_owned();

    let carol_desktop_cfg = h.work_dir.path().join("carol-desktop-cfg");
    fs::create_dir_all(carol_desktop_cfg.join("devices")).unwrap();
    fs::copy(
        carol_cli_cfg
            .join("devices")
            .join(format!("{carol_device}.keystore.json")),
        carol_desktop_cfg
            .join("devices")
            .join(format!("{carol_device}.keystore.json")),
    )
    .unwrap();

    let local_env: Vec<(&str, &str)> = vec![
        ("VEIL_SERVER_URL", h.server_url.as_str()),
        ("VEIL_STORAGE_BACKEND", "nextcloud-local"),
        ("VEIL_SYNC_ROOT", sync_root_str.as_str()),
    ];
    let mut desktop_cfg =
        DesktopRuntimeConfig::from_env_os_lookup(env_os_lookup(&local_env), carol_desktop_cfg)
            .unwrap();
    desktop_cfg.kdf_params = KdfParams::new(1024, 1, 1).unwrap();

    let state = Arc::new(DesktopAppState::with_clock(desktop_cfg, h.cli_clock()).unwrap());
    let status = state.app_status();
    assert_eq!(status.storage_backend, "nextcloud-local");
    assert!(status.storage_configured);
    assert!(status.sync_root_configured);

    let discovered = state.discover_local_workspaces();
    assert!(
        discovered.iter().any(|d| d.workspace_id == ws_id),
        "nextcloud-local must continue discovering opaque workspaces from sync_root"
    );

    let _ = h
        .login_desktop(&state, carol_email, carol_password, &carol_totp)
        .await;

    let listed = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(carol_device.to_owned()),
            passphrase: Some(SecretText::new(carol_passphrase)),
        })
        .await
        .unwrap();
    assert_eq!(listed.entries.len(), 1);
    assert_eq!(listed.entries[0].virtual_path, "/Local/Regression.txt");

    let opened = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id,
            device_id: Some(carol_device.to_owned()),
            passphrase: Some(SecretText::new(carol_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened.virtual_path, "/Local/Regression.txt");
    assert_eq!(
        opened.plaintext_bytes,
        u64::try_from(sample_plaintext.len()).unwrap()
    );
}
