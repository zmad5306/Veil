//! ADR-005 Story 4 (Milestone M4) — Comprehensive CLI E2E Suite for Blind-Storage
//! `BlobFreshnessCommitment` Enforcement, Zero-`IfMatch` CAS Writes, Monotonic Pins, and
//! `veil admin audit-checkpoint verify|pin` / `audit-verify`.
//!
//! Exercises the real in-process `veil-server`, programmable Axum `MitmProxy` (with real server
//! capability signing key for colluding-server attacks!), and `ReplayMockDavServer` (recording
//! every `WebDAV` `If-Match` / `If-None-Match` header and supporting ciphertext replay injection).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, LAST_MODIFIED};
use axum::http::{HeaderValue, Request, StatusCode};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeZone as _, Utc};
use clap::Parser as _;
use reqwest::Client;
use ring::signature::Ed25519KeyPair;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    AUDIT_CHECKPOINT_PIN_FILENAME, AuditCheckpointDto, AuditCheckpointPinFile, CapabilityClaimsDto,
    Cli, CliClock, CliError, ERR_AUDIT_ROLLBACK_DETECTED, ERR_BLOB_ROLLBACK_DETECTED,
    ERR_COMMITMENT_CONFLICT, ERR_MANIFEST_ROLLBACK_DETECTED, EncryptedDeviceKeystore,
    EpochVerificationMode, ScriptedSecretInput, SecretText, SessionStore, SignedCapabilityClaimDto,
    VeilApiClient, WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    WkekEpochCommitmentDto, WorkspaceStateStore, ephemeral_retrieve_verified,
    run_cli_with_io_clock_and_env, verify_and_unlock_workspace_epoch,
};
use veil_core::{DeviceId, ResourceId, WorkspaceId};
use veil_crypto::{
    EncryptedWorkspaceManifest, KdfParams, MemoryLockPolicy, OpaqueBlobName, PayloadKey,
    PurgeRegistry, SignedAuditCheckpoint, UnsignedBlobFreshnessCommitment,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock, ExchangeSessionManager,
    InMemoryAuditStore, InMemoryDpopNonceStore, InMemoryIdentityStore, ServerConfig, build_router,
};

const BOOTSTRAP_SECRET: &str = "m4_cli_e2e_bootstrap_secret_0123456789";
const CAP_SIGNING_SEED: [u8; 32] = [0x6b; 32];
const AUDIT_SIGNING_SEED: [u8; 32] = [0x7c; 32];
const WEBDAV_USER: &str = "veil-m4-dav";
const WEBDAV_PASSWORD: &str = "m4-webdav-app-password-9876";

// ---------------------------------------------------------------------------
// Deterministic Clock
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TestClock {
    epoch_secs: AtomicI64,
}

impl TestClock {
    fn new(start: DateTime<Utc>) -> Self {
        Self {
            epoch_secs: AtomicI64::new(start.timestamp()),
        }
    }

    fn advance(&self, delta_secs: i64) {
        self.epoch_secs.fetch_add(delta_secs, Ordering::SeqCst);
    }

    fn now(&self) -> DateTime<Utc> {
        Utc.timestamp_opt(self.epoch_secs.load(Ordering::SeqCst), 0)
            .single()
            .unwrap()
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        Self::now(self)
    }
}

// ---------------------------------------------------------------------------
// ReplayMockDavServer (records every PUT If-Match / If-None-Match + supports replay)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedDavPut {
    path: String,
    if_match: Option<String>,
    if_none_match: Option<String>,
}

#[derive(Debug, Clone)]
struct StoredDavBlob {
    bytes: Vec<u8>,
    etag: String,
    last_modified: String,
}

struct ReplayMockDavState {
    expected_auth: String,
    collections: BTreeSet<String>,
    blobs: BTreeMap<String, StoredDavBlob>,
    historical_blobs: BTreeMap<String, Vec<u8>>,
    replay_overrides: BTreeMap<String, Vec<u8>>,
    sequenced_get_overrides: BTreeMap<String, VecDeque<Vec<u8>>>,
    puts: Vec<RecordedDavPut>,
    gets: Vec<String>,
    deletes: Vec<String>,
    etag_counter: u64,
}

impl ReplayMockDavState {
    fn new(user: &str, expected_auth: String) -> Self {
        let mut collections = BTreeSet::new();
        collections.insert("/remote.php/dav/files".to_owned());
        collections.insert(format!("/remote.php/dav/files/{user}"));
        Self {
            expected_auth,
            collections,
            blobs: BTreeMap::new(),
            historical_blobs: BTreeMap::new(),
            replay_overrides: BTreeMap::new(),
            sequenced_get_overrides: BTreeMap::new(),
            puts: Vec::new(),
            gets: Vec::new(),
            deletes: Vec::new(),
            etag_counter: 0,
        }
    }

    fn next_etag(&mut self) -> String {
        self.etag_counter += 1;
        format!("m4-dav-etag-{}", self.etag_counter)
    }

    fn blob_path(ws_id: &str, blob_id: &str) -> String {
        format!("/remote.php/dav/files/{WEBDAV_USER}/Veil/{ws_id}/{blob_id}")
    }

    fn if_match_put_count(&self) -> usize {
        self.puts.iter().filter(|p| p.if_match.is_some()).count()
    }

    fn if_none_match_star_put_count(&self) -> usize {
        self.puts
            .iter()
            .filter(|p| p.if_none_match.as_deref().map(str::trim) == Some("*"))
            .count()
    }
}

struct ReplayMockDavServer {
    base_url: String,
    state: Arc<Mutex<ReplayMockDavState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl ReplayMockDavServer {
    async fn start() -> Self {
        let basic_auth = format!(
            "Basic {}",
            BASE64_STANDARD.encode(format!("{WEBDAV_USER}:{WEBDAV_PASSWORD}"))
        );
        let shared = Arc::new(Mutex::new(ReplayMockDavState::new(WEBDAV_USER, basic_auth)));
        let app = Router::new()
            .fallback(handle_replay_dav_request)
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

    fn lock(&self) -> std::sync::MutexGuard<'_, ReplayMockDavState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for ReplayMockDavServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn empty_dav_response(status: StatusCode) -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = status;
    r
}

fn strip_quotes(raw: &str) -> String {
    let t = raw.trim();
    let t = t.strip_prefix("W/").unwrap_or(t);
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(t)
        .to_owned()
}

async fn handle_replay_dav_request(
    State(state): State<Arc<Mutex<ReplayMockDavState>>>,
    req: Request<Body>,
) -> Response {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let norm_path = if path.len() > 1 {
        path.trim_end_matches('/').to_owned()
    } else {
        path
    };
    let auth_hdr = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let if_match_hdr = req
        .headers()
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let if_none_match_hdr = req
        .headers()
        .get("if-none-match")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let depth_hdr = req
        .headers()
        .get("depth")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let body_bytes = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();

    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
    if auth_hdr.as_deref() != Some(st.expected_auth.as_str()) {
        return empty_dav_response(StatusCode::UNAUTHORIZED);
    }

    match method.as_str() {
        "MKCOL" => {
            if st.collections.contains(&norm_path) || st.blobs.contains_key(&norm_path) {
                return empty_dav_response(StatusCode::METHOD_NOT_ALLOWED);
            }
            let parent = norm_path.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
            if !st.collections.contains(&parent) {
                return empty_dav_response(StatusCode::CONFLICT);
            }
            st.collections.insert(norm_path);
            empty_dav_response(StatusCode::CREATED)
        }
        "PROPFIND" => {
            let depth = depth_hdr.as_deref().unwrap_or("1");
            if depth == "0" {
                if let Some(blob) = st.blobs.get(&norm_path) {
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>{norm_path}</d:href>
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
                        blob.etag,
                        blob.bytes.len(),
                        blob.last_modified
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
    <d:href>{norm_path}/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#
                    );
                    let mut resp = Response::new(Body::from(xml));
                    *resp.status_mut() = StatusCode::MULTI_STATUS;
                    resp.headers_mut().insert(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/xml; charset=utf-8"),
                    );
                    return resp;
                }
                return empty_dav_response(StatusCode::NOT_FOUND);
            }
            if !st.collections.contains(&norm_path) {
                return empty_dav_response(StatusCode::NOT_FOUND);
            }
            let prefix = format!("{norm_path}/");
            let mut xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>{norm_path}/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>"#
            );
            for (p, b) in &st.blobs {
                if let Some(rest) = p.strip_prefix(&prefix)
                    && !rest.contains('/')
                {
                    let _ = write!(
                        xml,
                        "
  <d:response>
    <d:href>{p}</d:href>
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
                        b.etag,
                        b.bytes.len(),
                        b.last_modified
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
            st.gets.push(norm_path.clone());
            let Some(blob) = st.blobs.get(&norm_path).cloned() else {
                return empty_dav_response(StatusCode::NOT_FOUND);
            };
            let served_bytes = if let Some(queue) = st.sequenced_get_overrides.get_mut(&norm_path)
                && let Some(next_bytes) = queue.pop_front()
            {
                next_bytes
            } else {
                st.replay_overrides
                    .get(&norm_path)
                    .cloned()
                    .unwrap_or_else(|| blob.bytes.clone())
            };
            let mut resp = Response::new(Body::from(served_bytes.clone()));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            resp.headers_mut().insert(
                CONTENT_LENGTH,
                HeaderValue::from_str(&served_bytes.len().to_string()).unwrap(),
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
            st.puts.push(RecordedDavPut {
                path: norm_path.clone(),
                if_match: if_match_hdr.clone(),
                if_none_match: if_none_match_hdr.clone(),
            });
            let parent = norm_path.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
            if !st.collections.contains(&parent) {
                return empty_dav_response(StatusCode::CONFLICT);
            }
            let existed = st.blobs.contains_key(&norm_path);
            if if_none_match_hdr.as_deref().map(str::trim) == Some("*") && existed {
                return empty_dav_response(StatusCode::PRECONDITION_FAILED);
            }
            if let Some(expected) = if_match_hdr.as_deref() {
                let clean = strip_quotes(expected);
                let cur = st.blobs.get(&norm_path).map(|b| b.etag.as_str());
                if cur != Some(clean.as_str()) {
                    return empty_dav_response(StatusCode::PRECONDITION_FAILED);
                }
            }
            let new_etag = st.next_etag();
            let last_modified = Utc::now().to_rfc2822();
            st.historical_blobs
                .insert(norm_path.clone(), body_bytes.clone());
            st.blobs.insert(
                norm_path,
                StoredDavBlob {
                    bytes: body_bytes,
                    etag: new_etag.clone(),
                    last_modified,
                },
            );
            let mut resp = empty_dav_response(if existed {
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
            if let Some(expected) = if_match_hdr.as_deref() {
                let clean = strip_quotes(expected);
                let cur = st.blobs.get(&norm_path).map(|b| b.etag.as_str());
                if cur != Some(clean.as_str()) {
                    return empty_dav_response(StatusCode::PRECONDITION_FAILED);
                }
            }
            st.deletes.push(norm_path.clone());
            if st.blobs.remove(&norm_path).is_some() {
                empty_dav_response(StatusCode::NO_CONTENT)
            } else {
                empty_dav_response(StatusCode::NOT_FOUND)
            }
        }
        _ => empty_dav_response(StatusCode::METHOD_NOT_ALLOWED),
    }
}

// ---------------------------------------------------------------------------
// Programmable Axum MITM / Fault-Injection Proxy
// ---------------------------------------------------------------------------

type ResponseMutator = Arc<dyn Fn(&str, &str, Value) -> Value + Send + Sync>;
type RequestInterceptor = Arc<dyn Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync>;
type AuditAttackMutator = Box<dyn Fn(&mut Value) + Send + Sync>;

struct ProxyCounters {
    post_commitment: AtomicUsize,
    get_audit_checkpoint: AtomicUsize,
    get_historical_signers: AtomicUsize,
    get_wkek_commitment_v2: AtomicUsize,
}

impl ProxyCounters {
    fn new() -> Self {
        Self {
            post_commitment: AtomicUsize::new(0),
            get_audit_checkpoint: AtomicUsize::new(0),
            get_historical_signers: AtomicUsize::new(0),
            get_wkek_commitment_v2: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.post_commitment.store(0, Ordering::SeqCst);
        self.get_audit_checkpoint.store(0, Ordering::SeqCst);
        self.get_historical_signers.store(0, Ordering::SeqCst);
        self.get_wkek_commitment_v2.store(0, Ordering::SeqCst);
    }
}

struct ProxyState {
    upstream: String,
    http: Client,
    counters: Arc<ProxyCounters>,
    mutator: Mutex<Option<ResponseMutator>>,
    interceptor: Mutex<Option<RequestInterceptor>>,
}

async fn proxy_handler(State(st): State<Arc<ProxyState>>, req: Request<Body>) -> Response {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| path.clone(), ToString::to_string);

    if method == "POST" && path.ends_with("/commitment") {
        st.counters.post_commitment.fetch_add(1, Ordering::SeqCst);
    } else if method == "GET" && path == "/v1/admin/audit-log/checkpoint" {
        st.counters
            .get_audit_checkpoint
            .fetch_add(1, Ordering::SeqCst);
    } else if method == "GET" && path.contains("/historical-signers/") {
        st.counters
            .get_historical_signers
            .fetch_add(1, Ordering::SeqCst);
    } else if method == "GET"
        && path.ends_with("/wkek-commitment")
        && path_and_query.contains("wk_version=2")
    {
        st.counters
            .get_wkek_commitment_v2
            .fetch_add(1, Ordering::SeqCst);
    }

    let interceptor = st
        .interceptor
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(hook) = interceptor
        && let Some((status, body_json)) = hook(&method, &path)
    {
        let mut resp = Response::new(Body::from(body_json.to_string()));
        *resp.status_mut() = status;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        return resp;
    }

    let upstream_url = format!("{}{path_and_query}", st.upstream);
    let mut req_builder = st.http.request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        upstream_url,
    );
    for (k, v) in req.headers() {
        if k.as_str().eq_ignore_ascii_case("host")
            || k.as_str().eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        req_builder = req_builder.header(k.as_str(), v.as_bytes());
    }
    let body_bytes = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let upstream_resp = req_builder.body(body_bytes).send().await.unwrap();
    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
    let resp_headers = upstream_resp.headers().clone();
    let mut resp_bytes = upstream_resp.bytes().await.unwrap().to_vec();

    let mutator = st
        .mutator
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(hook) = mutator
        && status.is_success()
        && let Ok(parsed) = serde_json::from_slice::<Value>(&resp_bytes)
    {
        let mutated = hook(&method, &path, parsed);
        resp_bytes = serde_json::to_vec(&mutated).unwrap();
    }

    let mut out = Response::new(Body::from(resp_bytes));
    *out.status_mut() = status;
    for (k, v) in &resp_headers {
        if k.as_str().eq_ignore_ascii_case("content-length")
            || k.as_str().eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            axum::http::header::HeaderName::from_bytes(k.as_str().as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            out.headers_mut().insert(name, val);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Re-sign Server CapabilityClaims (for Colluding-Server E2E Attacks!)
// ---------------------------------------------------------------------------

fn resign_capability_claim_in_retrieve_json(body: &mut Value) {
    let mut claim: SignedCapabilityClaimDto =
        serde_json::from_value(body["capability_claim"].clone()).unwrap();
    claim.claims.current_blob_id = body["current_blob_id"].as_str().map(str::to_owned);
    claim.claims.current_blob_sha256_hex =
        body["current_blob_sha256_hex"].as_str().map(str::to_owned);
    claim.claims.current_revision = body["current_revision"].as_u64();
    if let Some(kv) = body["current_key_version"].as_u64() {
        claim.claims.key_version = u32::try_from(kv).unwrap();
    }
    let kp = Ed25519KeyPair::from_seed_unchecked(&CAP_SIGNING_SEED).unwrap();
    let signing_bytes = claim.claims.canonical_signing_bytes().unwrap();
    let sig = kp.sign(&signing_bytes);
    claim.signature_b64 = BASE64_STANDARD.encode(sig.as_ref());
    body["capability_claim"] = serde_json::to_value(&claim).unwrap();
}

// ---------------------------------------------------------------------------
// Unified M4 E2E Harness
// ---------------------------------------------------------------------------

struct Actor {
    user_id: String,
    device_id: String,
    totp_secret: String,
    dev_passphrase: String,
    root_passphrase: String,
    root_pk_b64: Option<String>,
    config_dir: PathBuf,
}

#[derive(Debug)]
struct CliRunResult {
    stdout: String,
    #[allow(dead_code)]
    stderr: String,
}

impl CliRunResult {
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim())
            .unwrap_or_else(|e| panic!("invalid CLI JSON stdout `{}`: {e}", self.stdout))
    }
}

struct M4Harness {
    server_url: String,
    proxy_url: String,
    clock: Arc<TestClock>,
    http: Client,
    dav: ReplayMockDavServer,
    proxy: Arc<ProxyState>,
    counters: Arc<ProxyCounters>,
    state: AppState,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
    _proxy_handle: tokio::task::JoinHandle<()>,
}

impl M4Harness {
    async fn start(audit_interval_events: u64) -> Self {
        Self::start_with_require_commitments(audit_interval_events, false).await
    }

    async fn start_with_require_commitments(
        audit_interval_events: u64,
        require_blob_commitments: bool,
    ) -> Self {
        let start_time = Utc::now() + chrono::TimeDelta::minutes(10);
        let clock = Arc::new(TestClock::new(start_time));
        let (identity, policy, key_vault) = InMemoryIdentityStore::new_linked_triple(64);
        let identity = Arc::new(identity);
        let policy = Arc::new(policy);
        let key_vault = Arc::new(key_vault);
        let audit = Arc::new(InMemoryAuditStore::new());
        let exchange = Arc::new(ExchangeSessionManager::new());
        let dpop = Arc::new(InMemoryDpopNonceStore::new());

        let env_map: HashMap<String, String> = HashMap::from([
            ("VEIL_TOTP_ENCRYPTION_KEY".to_owned(), "5a".repeat(32)),
            (
                "VEIL_CAPABILITY_SIGNING_KEY".to_owned(),
                hex::encode(CAP_SIGNING_SEED),
            ),
            (
                "VEIL_AUDIT_CHECKPOINT_SIGNING_KEY".to_owned(),
                hex::encode(AUDIT_SIGNING_SEED),
            ),
            (
                "VEIL_AUDIT_CHECKPOINT_KEY_ID".to_owned(),
                "m4-audit-ckpt-v1".to_owned(),
            ),
            (
                "VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS".to_owned(),
                audit_interval_events.to_string(),
            ),
            (
                "VEIL_ADMIN_BOOTSTRAP_TOKEN".to_owned(),
                BOOTSTRAP_SECRET.to_owned(),
            ),
            ("VEIL_REQUIRE_DEVICE_POP".to_owned(), "false".to_owned()),
            (
                "VEIL_REQUIRE_BLOB_COMMITMENTS".to_owned(),
                require_blob_commitments.to_string(),
            ),
            ("VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(), "false".to_owned()),
        ]);
        let mut cfg = ServerConfig::from_lookup(|k| env_map.get(k).cloned()).unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.access_token_ttl_secs = 3600;
        cfg.refresh_token_ttl_secs = 7200;
        cfg.step_up_ttl_secs = 300;
        cfg.capability_claim_ttl_secs = 120;
        cfg.totp_max_attempts = 20;
        cfg.auth_rate_limit_max_requests = 10_000;

        let state = AppState::with_all_stores_and_dpop(
            Arc::new(cfg),
            identity,
            policy,
            key_vault,
            audit,
            exchange,
            dpop,
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .unwrap();

        let srv_router = build_router(state.clone());
        let srv_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let server_url = format!("http://{srv_addr}");
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                srv_listener,
                srv_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let counters = Arc::new(ProxyCounters::new());
        let proxy = Arc::new(ProxyState {
            upstream: server_url.clone(),
            http: Client::new(),
            counters: Arc::clone(&counters),
            mutator: Mutex::new(None),
            interceptor: Mutex::new(None),
        });
        let proxy_router = Router::new()
            .fallback(proxy_handler)
            .with_state(Arc::clone(&proxy));
        let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_url = format!("http://{proxy_addr}");
        let proxy_handle = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_router).await;
        });

        let dav = ReplayMockDavServer::start().await;

        Self {
            server_url,
            proxy_url,
            clock,
            http: Client::new(),
            dav,
            proxy,
            counters,
            state,
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
            _proxy_handle: proxy_handle,
        }
    }

    fn cli_clock(&self) -> CliClock {
        let c = Arc::clone(&self.clock);
        Arc::new(move || c.now())
    }

    fn advance_totp(&self) {
        self.clock.advance(31);
    }

    fn totp_code(&self, secret_b32: &str) -> String {
        let bytes = Secret::Encoded(secret_b32.to_owned()).to_bytes().unwrap();
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            bytes,
            None,
            "m4@veil.test".to_owned(),
        )
        .unwrap();
        totp.generate(u64::try_from(self.clock.now().timestamp()).unwrap())
    }

    fn set_mutator(&self, f: impl Fn(&str, &str, Value) -> Value + Send + Sync + 'static) {
        *self
            .proxy
            .mutator
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    fn clear_mutator(&self) {
        *self
            .proxy
            .mutator
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn set_interceptor(
        &self,
        f: impl Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync + 'static,
    ) {
        *self
            .proxy
            .interceptor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    fn clear_interceptor(&self) {
        *self
            .proxy
            .interceptor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CliRunResult, CliError> {
        let mut argv: Vec<String> = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            self.proxy_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
            "--storage-backend".to_owned(),
            "nextcloud".to_owned(),
            "--nextcloud-url".to_owned(),
            self.dav.base_url.clone(),
            "--nextcloud-user".to_owned(),
            WEBDAV_USER.to_owned(),
            "--nextcloud-allow-insecure-http".to_owned(),
        ];
        argv.extend(args.iter().map(|s| (*s).to_owned()));
        let cli = Cli::try_parse_from(&argv).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let env_map: HashMap<String, String> = HashMap::from([(
            "VEIL_NEXTCLOUD_APP_PASSWORD".to_owned(),
            WEBDAV_PASSWORD.to_owned(),
        )]);
        let res = run_cli_with_io_clock_and_env(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            input,
            &mut stdout,
            &mut stderr,
            |k| env_map.get(k).map(std::ffi::OsString::from),
        )
        .await;
        res.map(|()| CliRunResult {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    async fn run_cli_no_storage(
        &self,
        config_dir: &Path,
        args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CliRunResult, CliError> {
        let mut argv: Vec<String> = vec![
            "veil".to_owned(),
            "--server".to_owned(),
            self.proxy_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
        ];
        argv.extend(args.iter().map(|s| (*s).to_owned()));
        let cli = Cli::try_parse_from(&argv).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let res = run_cli_with_io_clock_and_env(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            input,
            &mut stdout,
            &mut stderr,
            |_| None,
        )
        .await;
        res.map(|()| CliRunResult {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    async fn create_actor(
        &self,
        name: &str,
        device_id: &str,
        is_admin: bool,
        init_signed_identity: bool,
    ) -> Actor {
        let account_pw = format!("AccountPass-{name}!123");
        let dev_passphrase = format!("DevPass-{name}!456");
        let root_passphrase = format!("RootPass-{name}!789");
        let config_dir = self.work_dir.path().join(format!("cfg_{name}"));

        let reg_path = if is_admin {
            "/v1/admin/bootstrap"
        } else {
            "/v1/auth/register"
        };
        let mut req = self
            .http
            .post(format!("{}{reg_path}", self.server_url))
            .json(&json!({ "username": name, "password": account_pw }));
        if is_admin {
            req = req.header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: Value = resp.json().await.unwrap();
        let user_id = body["user_id"].as_str().unwrap().to_owned();

        // Login via CLI.
        let mut login_in = ScriptedSecretInput::from_stdin_lines([account_pw.as_str()]);
        let _ = self
            .run_cli_no_storage(
                &config_dir,
                &["--json", "login", "--username", name, "--password-stdin"],
                &mut login_in,
            )
            .await
            .unwrap();

        // Enroll TOTP via CLI.
        let mut totp_enr_in = ScriptedSecretInput::from_stdin_lines([account_pw.as_str()]);
        let totp_enroll = self
            .run_cli_no_storage(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
                &mut totp_enr_in,
            )
            .await
            .unwrap()
            .json();
        let totp_secret = totp_enroll["secret_base32"].as_str().unwrap().to_owned();

        self.advance_totp();
        let code = self.totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([code.as_str()]);
        let _ = self
            .run_cli_no_storage(
                &config_dir,
                &["--json", "totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await
            .unwrap();

        // Enroll v3 Ed25519 DPoP device via CLI.
        self.advance_totp();
        let code = self.totp_code(&totp_secret);
        let mut dev_in =
            ScriptedSecretInput::from_stdin_lines([dev_passphrase.as_str(), code.as_str()]);
        let _ = self
            .run_cli_no_storage(
                &config_dir,
                &[
                    "--json",
                    "device",
                    "enroll",
                    "--device-id",
                    device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut dev_in,
            )
            .await
            .unwrap();

        let root_pk_b64 = if init_signed_identity {
            self.advance_totp();
            let code = self.totp_code(&totp_secret);
            let mut id_in = ScriptedSecretInput::from_stdin_lines([
                code.as_str(),
                dev_passphrase.as_str(),
                root_passphrase.as_str(),
            ]);
            let init_json = self
                .run_cli_no_storage(
                    &config_dir,
                    &[
                        "--json",
                        "identity",
                        "init",
                        "--passphrase-stdin",
                        "--root-passphrase-stdin",
                        "--totp-stdin",
                    ],
                    &mut id_in,
                )
                .await
                .unwrap()
                .json();
            Some(
                init_json["root_public_key_b64"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        } else {
            None
        };

        Actor {
            user_id,
            device_id: device_id.to_owned(),
            totp_secret,
            dev_passphrase,
            root_passphrase,
            root_pk_b64,
            config_dir,
        }
    }

    async fn create_workspace(&self, owner: &Actor, name: &str) -> Value {
        self.advance_totp();
        let code = self.totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            code.as_str(),
            owner.dev_passphrase.as_str(),
            owner.root_passphrase.as_str(),
        ]);
        self.run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                name,
                "--totp-stdin",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap()
        .json()
    }

    async fn add_member(&self, owner: &Actor, ws_id: &str, member: &Actor, role: &str) {
        self.advance_totp();
        let code = self.totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            owner.dev_passphrase.as_str(),
            code.as_str(),
            owner.root_passphrase.as_str(),
        ]);
        let mut args = vec![
            "--json",
            "workspace",
            "add-member",
            "--workspace-id",
            ws_id,
            "--user-id",
            &member.user_id,
            "--role",
            role,
            "--passphrase-stdin",
            "--totp-stdin",
            "--root-passphrase-stdin",
        ];
        if let Some(ref pk_b64) = member.root_pk_b64 {
            args.push("--member-root-pk");
            args.push(pk_b64.as_str());
        }
        let _ = self
            .run_cli(&owner.config_dir, &args, &mut inp)
            .await
            .unwrap();
    }

    async fn encrypt_doc(
        &self,
        actor: &Actor,
        ws_id: &str,
        vpath: &str,
        plaintext: &[u8],
    ) -> Result<CliRunResult, CliError> {
        let tmp_in = self
            .work_dir
            .path()
            .join(format!("in_{}.bin", OpaqueBlobName::random().as_str()));
        fs::write(&tmp_in, plaintext).unwrap();
        self.advance_totp();
        let code = self.totp_code(&actor.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([actor.dev_passphrase.as_str(), code.as_str()]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                ws_id,
                "--input",
                tmp_in.to_str().unwrap(),
                "--virtual-path",
                vpath,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }

    async fn update_doc(
        &self,
        actor: &Actor,
        ws_id: &str,
        res_id: &str,
        plaintext: &[u8],
    ) -> Result<CliRunResult, CliError> {
        let tmp_in = self
            .work_dir
            .path()
            .join(format!("upd_{}.bin", OpaqueBlobName::random().as_str()));
        fs::write(&tmp_in, plaintext).unwrap();
        self.advance_totp();
        let code = self.totp_code(&actor.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([actor.dev_passphrase.as_str(), code.as_str()]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "update",
                "--workspace-id",
                ws_id,
                "--resource-id",
                res_id,
                "--input",
                tmp_in.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }

    async fn open_doc(
        &self,
        actor: &Actor,
        ws_id: &str,
        res_id: &str,
    ) -> Result<CliRunResult, CliError> {
        self.advance_totp();
        let code = self.totp_code(&actor.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([actor.dev_passphrase.as_str(), code.as_str()]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                ws_id,
                "--resource-id",
                res_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }

    async fn list_ws(&self, actor: &Actor, ws_id: &str) -> Result<CliRunResult, CliError> {
        self.advance_totp();
        let code = self.totp_code(&actor.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([actor.dev_passphrase.as_str(), code.as_str()]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "list",
                "--workspace-id",
                ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }

    async fn status_ws(&self, actor: &Actor, ws_id: &str) -> Result<CliRunResult, CliError> {
        self.advance_totp();
        let code = self.totp_code(&actor.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([actor.dev_passphrase.as_str(), code.as_str()]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "workspace",
                "status",
                "--workspace-id",
                ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }

    #[allow(clippy::unused_self)]
    fn sign_commitment_with_actor(
        &self,
        actor: &Actor,
        unsigned: UnsignedBlobFreshnessCommitment,
    ) -> veil_crypto::SignedBlobFreshnessCommitment {
        let store = SessionStore::new(actor.config_dir.clone());
        let dev_id = DeviceId::new(&actor.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        let signed = kp
            .with_lock(|k| k.sign_blob_freshness_commitment(unsigned))
            .unwrap();
        kp.purge_now();
        signed
    }
}

// ============================================================================
// Test 1: Committed Write Lifecycle, Zero `If-Match` PUTs & Monotonic Pins
// ============================================================================

#[tokio::test]
async fn t01_committed_write_lifecycle_and_zero_if_match_over_webdav() {
    let h = M4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t01", "dev_alice_t01", true, true)
        .await;
    let bob = h.create_actor("bob_t01", "dev_bob_t01", false, true).await;

    let ws_json = h.create_workspace(&alice, "M4 Lifecycle Vault").await;
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // 1. Encrypt, list, open, update, share, status, rotate-wkek, rotate-all.
    let enc = h
        .encrypt_doc(&alice, &ws_id, "/docs/spec.md", b"m4-rev1-secret")
        .await
        .unwrap()
        .json();
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();
    assert_eq!(enc["manifest_revision"], 2);

    let list_json = h.list_ws(&bob, &ws_id).await.unwrap().json();
    assert_eq!(list_json["manifest_revision"], 2);

    let open_json = h.open_doc(&bob, &ws_id, &res_id).await.unwrap().json();
    assert_eq!(
        open_json["plaintext_sha256"],
        hex::encode(Sha256::digest(b"m4-rev1-secret"))
    );

    let upd = h
        .update_doc(&bob, &ws_id, &res_id, b"m4-rev2-secret")
        .await
        .unwrap()
        .json();
    assert_eq!(upd["new_key_version"], 2);
    assert!(upd["opaque_blob_id"].as_str().is_some());
    assert_eq!(
        h.list_ws(&bob, &ws_id).await.unwrap().json()["manifest_revision"],
        3
    );

    // Encrypt a `--restricted` document and share it to bob (records `shares:<res>` in manifest
    // via fresh-blob `IfNotExists` + `POST .../commitment` CAS with ZERO `If-Match` PUTs!).
    let restricted_in_path = h.work_dir.path().join("restricted_t01.bin");
    fs::write(&restricted_in_path, b"m4-restricted-secret").unwrap();
    h.advance_totp();
    let r_totp = h.totp_code(&alice.totp_secret);
    let mut r_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), r_totp.as_str()]);
    let enc_restricted = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                restricted_in_path.to_str().unwrap(),
                "--virtual-path",
                "/docs/restricted.md",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut r_in,
        )
        .await
        .unwrap()
        .json();
    let restricted_res_id = enc_restricted["resource_id"].as_str().unwrap().to_owned();

    h.advance_totp();
    let share_totp = h.totp_code(&alice.totp_secret);
    let mut share_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), share_totp.as_str()]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &restricted_res_id,
                "--recipient-user",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await
        .unwrap();

    let st_json = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st_json["wk_version"], 1);

    // Rotate WKEK (v1 -> v2) with signed manifest commitment.
    h.advance_totp();
    let rot_totp = h.totp_code(&alice.totp_secret);
    let mut rot_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), rot_totp.as_str()]);
    let rot_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_json["new_wk_version"], 2);

    // Rotate-all (updates doc + manifest across loop iterations).
    h.advance_totp();
    let ra_totp = h.totp_code(&alice.totp_secret);
    let mut ra_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), ra_totp.as_str()]);
    let ra_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ra_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(ra_json["rotated_documents"], 1);

    // Assert ZERO `If-Match` PUTs, 100% `If-None-Match: *` PUTs, and `POST .../commitment` invoked!
    {
        let dav = h.dav.lock();
        assert_eq!(
            dav.if_match_put_count(),
            0,
            "ZERO If-Match PUTs permitted across entire CLI lifecycle"
        );
        assert!(
            dav.puts.len() >= 6,
            "expected multiple fresh-blob PUTs, saw {}",
            dav.puts.len()
        );
        assert_eq!(
            dav.if_none_match_star_put_count(),
            dav.puts.len(),
            "100% of WebDAV PUTs must use If-None-Match: *"
        );
    }
    assert!(
        h.counters.post_commitment.load(Ordering::SeqCst) >= 3,
        "POST .../commitment must be used for encrypt/update/share/rotate-all manifest CAS"
    );

    // Assert WorkspaceStateStore v2 monotonic pins persisted with 0o600 (Unix) and survive legacy save().
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let state_v2 = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    let man_pin = state_v2.security_pin.manifest_commitment_pin().unwrap();
    assert!(man_pin.highest_revision >= 5);
    assert!(man_pin.last_commitment_authority_seq.is_some());
    let doc_pin = state_v2
        .security_pin
        .resource_commitment_pin(&res_id)
        .unwrap();
    assert!(doc_pin.highest_revision >= 2);
    assert!(doc_pin.last_commitment_authority_seq.is_some());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(ws_store.state_path(&ws_core))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "WorkspaceStateStore v2 file must be 0o600");
    }

    // Legacy save() preserves all v2 pins without regression.
    let v1_view = ws_store.load_optional(&ws_core).unwrap().unwrap();
    ws_store.save(&ws_core, &v1_view).unwrap();
    let reloaded = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    assert_eq!(
        reloaded.security_pin.manifest_commitment_pin(),
        Some(man_pin)
    );
    assert_eq!(
        reloaded.security_pin.resource_commitment_pin(&res_id),
        Some(doc_pin)
    );
}

// ============================================================================
// Test 2: Staged Blob Cleanup Policy (`408`/`429`/`5xx` vs Definitive 4xx) & 409 Retry
// ============================================================================

#[tokio::test]
async fn t02_staged_blob_cleanup_policy_and_commitment_conflict_retry() {
    let h = M4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t02", "dev_alice_t02", true, true)
        .await;
    let ws_json = h.create_workspace(&alice, "Staged Cleanup Vault").await;
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    let live_man_blob_id = ws_json["manifest_blob_id"].as_str().unwrap().to_owned();
    let live_man_path = ReplayMockDavState::blob_path(&ws_id, &live_man_blob_id);

    // 1. Ambiguous responses (`408`, `429`, `500`, `503`) MUST NOT delete staged manifest blob!
    for (status, code) in [
        (StatusCode::REQUEST_TIMEOUT, "REQUEST_TIMEOUT"),
        (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED"),
        (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR"),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "AUDIT_ANCHORING_UNAVAILABLE",
        ),
    ] {
        let code_owned = code.to_owned();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/commitment") {
                return Some((
                    status,
                    json!({"error": {"code": code_owned, "message": "injected ambiguous failure"}}),
                ));
            }
            None
        });
        let deletes_before = h.dav.lock().deletes.len();
        let blobs_before = h.dav.lock().blobs.len();
        let err = h
            .encrypt_doc(&alice, &ws_id, &format!("/ambig/{code}.txt"), b"payload")
            .await
            .unwrap_err();
        assert!(!err.is_definitive_server_rejection());
        let dav = h.dav.lock();
        assert_eq!(
            dav.deletes.len(),
            deletes_before,
            "ambiguous HTTP {status} MUST NOT delete staged manifest blob!"
        );
        assert!(
            dav.blobs.len() > blobs_before,
            "staged manifest blob must remain retained on ambiguous HTTP {status}"
        );
        assert!(
            dav.blobs.contains_key(&live_man_path),
            "old live manifest blob must remain untouched"
        );
    }

    // 2. Definitive 4xx (`403`, persistent `409 COMMITMENT_CONFLICT`) MUST delete staged manifest blob!
    for (status, code) in [
        (StatusCode::FORBIDDEN, "ACCESS_DENIED"),
        (StatusCode::CONFLICT, ERR_COMMITMENT_CONFLICT),
    ] {
        let code_owned = code.to_owned();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/commitment") {
                return Some((
                    status,
                    json!({"error": {"code": code_owned, "message": "injected definitive reject"}}),
                ));
            }
            None
        });
        let puts_before = h.dav.lock().puts.len();
        let err = h
            .encrypt_doc(&alice, &ws_id, &format!("/def/{code}.txt"), b"payload")
            .await
            .unwrap_err();
        assert!(err.is_definitive_server_rejection());
        let dav = h.dav.lock();
        let last_put = dav.puts.last().unwrap().path.clone();
        assert!(dav.puts.len() > puts_before);
        assert!(
            !dav.blobs.contains_key(&last_put),
            "definitive HTTP {status} MUST clean up uncommitted staged manifest blob `{last_put}`"
        );
        assert!(
            dav.blobs.contains_key(&live_man_path),
            "old live manifest blob must remain untouched after definitive rejection"
        );
    }

    // 3. Single transient `409 COMMITMENT_CONFLICT` -> automatic retry cleans staged blob and succeeds!
    let remaining = Arc::new(AtomicUsize::new(1));
    let rem_clone = Arc::clone(&remaining);
    h.set_interceptor(move |method, path| {
        if method == "POST"
            && path.ends_with("/commitment")
            && rem_clone
                .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return Some((
                StatusCode::CONFLICT,
                json!({"error": {"code": ERR_COMMITMENT_CONFLICT, "message": "transient CAS race"}}),
            ));
        }
        None
    });
    let ok = h
        .encrypt_doc(&alice, &ws_id, "/retry/ok.txt", b"retry-survived")
        .await
        .unwrap()
        .json();
    assert_eq!(ok["manifest_revision"], 2);
    assert_eq!(remaining.load(Ordering::SeqCst), 0);
    h.clear_interceptor();
}

// ============================================================================
// Test 3: Blind-Storage Replay, Single-Step Fork, Equivocation & Downgrade
// ============================================================================

#[tokio::test]
async fn t03_blind_storage_stale_replay_fork_equivocation_and_downgrade() {
    let h = M4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t03", "dev_alice_t03", true, true)
        .await;
    let ws_json = h.create_workspace(&alice, "Replay & Fork Vault").await;
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();

    // Encrypt doc rev 1 (manifest rev 2) -> update doc rev 2 (manifest rev 3).
    let enc1 = h
        .encrypt_doc(&alice, &ws_id, "/doc.txt", b"doc-v1")
        .await
        .unwrap()
        .json();
    let res_id = enc1["resource_id"].as_str().unwrap().to_owned();
    let doc_blob_v1 = enc1["opaque_blob_id"].as_str().unwrap().to_owned();
    let doc_v1_bytes = h
        .dav
        .lock()
        .historical_blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &doc_blob_v1))
        .unwrap()
        .clone();

    let man_v2_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let man_v2_bytes = h
        .dav
        .lock()
        .historical_blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &man_v2_blob))
        .unwrap()
        .clone();

    let upd2 = h
        .update_doc(&alice, &ws_id, &res_id, b"doc-v2")
        .await
        .unwrap()
        .json();
    let doc_blob_v2 = upd2["opaque_blob_id"].as_str().unwrap().to_owned();
    let man_v3_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let doc_v2_path = ReplayMockDavState::blob_path(&ws_id, &doc_blob_v2);
    let man_v3_path = ReplayMockDavState::blob_path(&ws_id, &man_v3_blob);

    // Pin rev 2 on doc & rev 3 on manifest by opening & listing cleanly.
    let _ = h.open_doc(&alice, &ws_id, &res_id).await.unwrap();
    let _ = h.list_ws(&alice, &ws_id).await.unwrap();

    // (a) Blind-storage stale document ciphertext replay (serve v1 bytes under v2 blob_id) -> BLOB_ROLLBACK_DETECTED!
    h.dav
        .lock()
        .replay_overrides
        .insert(doc_v2_path.clone(), doc_v1_bytes.clone());
    let err_doc_replay = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    assert!(
        err_doc_replay.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "expected BLOB_ROLLBACK_DETECTED on stale doc replay, got {err_doc_replay:?}"
    );
    h.dav.lock().replay_overrides.remove(&doc_v2_path);

    // (b) Blind-storage stale manifest replay across `list`, `workspace status`, `update`, `rotate-wkek`, `rotate-all`!
    h.dav
        .lock()
        .replay_overrides
        .insert(man_v3_path.clone(), man_v2_bytes);
    for (label, res) in [
        ("list", h.list_ws(&alice, &ws_id).await),
        ("status", h.status_ws(&alice, &ws_id).await),
        (
            "update",
            h.update_doc(&alice, &ws_id, &res_id, b"blocked").await,
        ),
    ] {
        let err = res.unwrap_err();
        assert!(
            err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
            "{label}: expected MANIFEST_ROLLBACK_DETECTED on stale manifest replay, got {err:?}"
        );
    }
    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut rot_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), t.as_str()]);
    let err_rot = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap_err();
    assert!(err_rot.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

    h.advance_totp();
    let t = h.totp_code(&alice.totp_secret);
    let mut ra_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), t.as_str()]);
    let err_ra = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ra_in,
        )
        .await
        .unwrap_err();
    assert!(err_ra.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));
    h.dav.lock().replay_overrides.remove(&man_v3_path);

    // (c) Single-step fork: pin is at doc rev 2 (H2); colluding server presents validly signed
    //     rev 3 whose `prev_blob_sha256` chains from H1 (NOT H2!) -> BLOB_ROLLBACK_DETECTED!
    let fork_bytes = b"forked-ciphertext-rev3".to_vec();
    let fork_sha: [u8; 32] = Sha256::digest(&fork_bytes).into();
    let h1_sha: [u8; 32] = Sha256::digest(&doc_v1_bytes).into();
    let fork_blob_id = OpaqueBlobName::random().as_str().to_owned();
    let fork_path = ReplayMockDavState::blob_path(&ws_id, &fork_blob_id);
    h.dav.lock().blobs.insert(
        fork_path,
        StoredDavBlob {
            bytes: fork_bytes.clone(),
            etag: "fork-etag".to_owned(),
            last_modified: Utc::now().to_rfc2822(),
        },
    );
    let fork_comm = h.sign_commitment_with_actor(
        &alice,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            key_version: 2,
            revision: 3,
            blob_id: fork_blob_id.clone(),
            blob_sha256: fork_sha,
            prev_blob_sha256: h1_sha, // Forked from H1 instead of pinned H2!
            authority_seq: 1,
            signer_user_id: alice.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: alice.device_id.clone(),
        },
    );
    let res_id_c = res_id.clone();
    let fork_blob_c = fork_blob_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_id_c.as_str())
        {
            body["current_blob_id"] = json!(fork_blob_c);
            body["current_blob_sha256_hex"] = json!(hex::encode(fork_sha));
            body["prev_blob_sha256_hex"] = json!(hex::encode(h1_sha));
            body["current_revision"] = json!(3);
            body["commitment_signature_b64"] =
                json!(BASE64_STANDARD.encode(fork_comm.signature.as_bytes()));
            resign_capability_claim_in_retrieve_json(&mut body);
        }
        body
    });
    let err_fork = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    assert!(
        err_fork.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "expected BLOB_ROLLBACK_DETECTED on single-step fork, got {err_fork:?}"
    );

    // (d) Same-revision equivocation: pin is at doc rev 2 (H2); colluding server serves validly signed rev 2 (H2' != H2)!
    let equiv_comm = h.sign_commitment_with_actor(
        &alice,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            key_version: 2,
            revision: 2,
            blob_id: fork_blob_id.clone(),
            blob_sha256: fork_sha,
            prev_blob_sha256: h1_sha,
            authority_seq: 1,
            signer_user_id: alice.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: alice.device_id.clone(),
        },
    );
    let res_id_c = res_id.clone();
    let fork_blob_c = fork_blob_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_id_c.as_str())
        {
            body["current_blob_id"] = json!(fork_blob_c);
            body["current_blob_sha256_hex"] = json!(hex::encode(fork_sha));
            body["prev_blob_sha256_hex"] = json!(hex::encode(h1_sha));
            body["current_revision"] = json!(2);
            body["commitment_signature_b64"] =
                json!(BASE64_STANDARD.encode(equiv_comm.signature.as_bytes()));
            resign_capability_claim_in_retrieve_json(&mut body);
        }
        body
    });
    let err_equiv = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    assert!(
        err_equiv.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "expected BLOB_ROLLBACK_DETECTED on same-revision equivocation, got {err_equiv:?}"
    );

    // (e) Committed-to-uncommitted downgrade: colluding server strips commitment from BOTH response & signed claim!
    let res_id_c = res_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_id_c.as_str())
        {
            for k in [
                "current_blob_sha256_hex",
                "prev_blob_sha256_hex",
                "current_revision",
                "commitment_signature_algorithm",
                "commitment_authority_seq",
                "commitment_signer_user_id",
                "commitment_signer_root_generation",
                "commitment_signer_roster_seq",
                "commitment_signer_device_id",
                "commitment_signature_b64",
                "commitment_pq_signature_b64",
            ] {
                body.as_object_mut().unwrap().remove(k);
            }
            resign_capability_claim_in_retrieve_json(&mut body);
        }
        body
    });
    let err_downgrade = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    assert!(
        err_downgrade.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "expected BLOB_ROLLBACK_DETECTED on committed-to-uncommitted downgrade, got {err_downgrade:?}"
    );
    h.clear_mutator();
}

// ============================================================================
// Test 4: Colluding Server + Viewer Forgery & Editor Manifest Key-Version Bump
// ============================================================================

#[tokio::test]
async fn t04_colluding_server_viewer_forgery_and_editor_manifest_kv_bump_rejected() {
    let h = M4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t04", "dev_alice_t04", true, true)
        .await;
    let editor = h.create_actor("ed_t04", "dev_ed_t04", false, true).await;
    let viewer = h.create_actor("vw_t04", "dev_vw_t04", false, true).await;

    let ws_json = h.create_workspace(&alice, "Collusion Vault").await;
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    h.add_member(&alice, &ws_id, &editor, "editor").await;
    h.add_member(&alice, &ws_id, &viewer, "viewer").await;

    // Alice creates doc rev 1 & pins workspace at authority_seq = 3, wk_version = 1.
    let enc = h
        .encrypt_doc(&alice, &ws_id, "/secret.txt", b"honest-doc")
        .await
        .unwrap()
        .json();
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();
    let doc_blob = enc["opaque_blob_id"].as_str().unwrap().to_owned();
    let doc_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &doc_blob))
        .unwrap()
        .bytes
        .clone();
    let doc_sha: [u8; 32] = Sha256::digest(&doc_bytes).into();
    let _ = h.list_ws(&alice, &ws_id).await.unwrap();

    // (a) Colluding server replaces doc commitment with a cryptographically valid commitment signed
    //     by Viewer's active DSK_d -> client MUST reject BEFORE decryption with BLOB_ROLLBACK_DETECTED!
    let viewer_comm = h.sign_commitment_with_actor(
        &viewer,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            key_version: 1,
            revision: 1,
            blob_id: doc_blob.clone(),
            blob_sha256: doc_sha,
            prev_blob_sha256: [0u8; 32],
            authority_seq: 3,
            signer_user_id: viewer.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: viewer.device_id.clone(),
        },
    );
    let res_id_c = res_id.clone();
    let vw_uid = viewer.user_id.clone();
    let vw_dev = viewer.device_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_id_c.as_str())
        {
            body["commitment_authority_seq"] = json!(3);
            body["commitment_signer_user_id"] = json!(vw_uid);
            body["commitment_signer_root_generation"] = json!(1);
            body["commitment_signer_roster_seq"] = json!(1);
            body["commitment_signer_device_id"] = json!(vw_dev);
            body["commitment_signature_b64"] =
                json!(BASE64_STANDARD.encode(viewer_comm.signature.as_bytes()));
            resign_capability_claim_in_retrieve_json(&mut body);
        }
        body
    });
    let err_viewer = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    assert!(
        err_viewer.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "expected BLOB_ROLLBACK_DETECTED for Viewer-signed commitment, got {err_viewer:?}"
    );
    h.clear_mutator();

    // (b) Alice legitimately rotates WKEK v1 -> v2 (manifest now at key_version 2), while `editor`
    //     attempts via colluding server to pass off a manifest key-version bump signed by `editor`!
    //     First pin viewer at wk_version 1 before rotating.
    let _ = h.list_ws(&viewer, &ws_id).await.unwrap();
    let man_v1_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let man_v1_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &man_v1_blob))
        .unwrap()
        .bytes
        .clone();
    let man_v1_sha: [u8; 32] = Sha256::digest(&man_v1_bytes).into();

    h.advance_totp();
    let rt = h.totp_code(&alice.totp_secret);
    let mut r_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), rt.as_str()]);
    let rot_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut r_in,
        )
        .await
        .unwrap()
        .json();
    let man_v2_blob = rot_json["new_manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let man_v2_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &man_v2_blob))
        .unwrap()
        .bytes
        .clone();
    let man_v2_sha: [u8; 32] = Sha256::digest(&man_v2_bytes).into();

    // Colluding server swaps manifest v2 commitment signer to `editor` (with valid Editor DSK_d sig!).
    let editor_kv2_comm = h.sign_commitment_with_actor(
        &editor,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            key_version: 2,
            revision: 3,
            blob_id: man_v2_blob.clone(),
            blob_sha256: man_v2_sha,
            prev_blob_sha256: man_v1_sha,
            authority_seq: 3,
            signer_user_id: editor.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: editor.device_id.clone(),
        },
    );
    let ed_uid = editor.user_id.clone();
    let ed_dev = editor.device_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            body["commitment_authority_seq"] = json!(3);
            body["commitment_signer_user_id"] = json!(ed_uid);
            body["commitment_signer_root_generation"] = json!(1);
            body["commitment_signer_roster_seq"] = json!(1);
            body["commitment_signer_device_id"] = json!(ed_dev);
            body["commitment_signature_b64"] =
                json!(BASE64_STANDARD.encode(editor_kv2_comm.signature.as_bytes()));
            resign_capability_claim_in_retrieve_json(&mut body);
        }
        body
    });
    // Viewer (pinned at wk_version=1) sees manifest key_version bump 1->2 signed by Editor -> REJECTED!
    let err_ed_kv2 = h.list_ws(&viewer, &ws_id).await.unwrap_err();
    assert!(
        err_ed_kv2.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "expected BLOB_ROLLBACK_DETECTED for Editor manifest key-version bump, got {err_ed_kv2:?}"
    );
    h.clear_mutator();
}

// ============================================================================
// Test 5: Offboarded/Revoked Signer Continuity via `/historical-signers` &
//         Revoked-at-Signing Rejection
// ============================================================================

#[tokio::test]
async fn t05_offboarded_revoked_signer_continuity_and_revoked_at_signing_rejection() {
    let h = M4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t05", "dev_alice_t05", true, true)
        .await;
    let bob = h.create_actor("bob_t05", "dev_bob_t05", false, true).await;
    let charlie = h
        .create_actor("charlie_t05", "dev_charlie_t05", false, true)
        .await;

    let ws_json = h.create_workspace(&alice, "Offboard Continuity").await;
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    h.add_member(&alice, &ws_id, &bob, "editor").await;
    h.add_member(&alice, &ws_id, &charlie, "viewer").await;

    // Bob (Editor) creates and updates a document + updates manifest while active at roster_seq=1.
    let enc = h
        .encrypt_doc(&bob, &ws_id, "/bob_report.txt", b"authored-by-bob-v1")
        .await
        .unwrap()
        .json();
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();
    let upd = h
        .update_doc(&bob, &ws_id, &res_id, b"authored-by-bob-v2")
        .await
        .unwrap()
        .json();
    let doc_blob_v2 = upd["opaque_blob_id"].as_str().unwrap().to_owned();
    let doc_v2_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &doc_blob_v2))
        .unwrap()
        .bytes
        .clone();
    let doc_v2_sha: [u8; 32] = Sha256::digest(&doc_v2_bytes).into();

    // Bob revokes `dev_bob_t05` (roster_seq=2 tombstones it!) AND Alice removes Bob via rotate-wkek!
    h.advance_totp();
    let rev_totp = h.totp_code(&bob.totp_secret);
    let mut rev_in = ScriptedSecretInput::from_stdin_lines([
        rev_totp.as_str(),
        bob.dev_passphrase.as_str(),
        bob.root_passphrase.as_str(),
    ]);
    let _ = h
        .run_cli_no_storage(
            &bob.config_dir,
            &[
                "--json",
                "device",
                "revoke",
                "--device-id",
                &bob.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
                "--root-passphrase-stdin",
            ],
            &mut rev_in,
        )
        .await
        .unwrap();

    h.advance_totp();
    let rm_totp = h.totp_code(&alice.totp_secret);
    let mut rm_in = ScriptedSecretInput::from_stdin_lines([
        alice.dev_passphrase.as_str(),
        rm_totp.as_str(),
        alice.root_passphrase.as_str(),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--remove-member",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
                "--root-passphrase-stdin",
            ],
            &mut rm_in,
        )
        .await
        .unwrap();

    // Alice AND Charlie (Viewer) can STILL list and open Bob's document via `/historical-signers/{bob}/roster`!
    h.counters.reset();
    let _ = h.list_ws(&alice, &ws_id).await.unwrap();
    let alice_open = h.open_doc(&alice, &ws_id, &res_id).await.unwrap().json();
    assert_eq!(
        alice_open["plaintext_sha256"],
        hex::encode(Sha256::digest(b"authored-by-bob-v2"))
    );
    let _ = h.list_ws(&charlie, &ws_id).await.unwrap();
    let charlie_open = h.open_doc(&charlie, &ws_id, &res_id).await.unwrap().json();
    assert_eq!(
        charlie_open["plaintext_sha256"],
        hex::encode(Sha256::digest(b"authored-by-bob-v2"))
    );
    assert!(
        h.counters.get_historical_signers.load(Ordering::SeqCst) >= 2,
        "readers must verify offboarded/revoked signer via /historical-signers"
    );

    // Negative sibling: commitment claiming `signer_roster_seq == 2` (where `dev_bob_t05` is ALREADY Revoked!)
    // MUST fail closed with `BLOB_ROLLBACK_DETECTED`!
    let prev_sha_v1 = [0xAAu8; 32];
    let bad_revoked_comm = h.sign_commitment_with_actor(
        &bob,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            key_version: 2,
            revision: 3,
            blob_id: doc_blob_v2.clone(),
            blob_sha256: doc_v2_sha,
            prev_blob_sha256: prev_sha_v1,
            authority_seq: 3,
            signer_user_id: bob.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 2, // Revoked at seq 2!
            signer_device_id: bob.device_id.clone(),
        },
    );
    let res_id_c = res_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_id_c.as_str())
        {
            body["current_revision"] = json!(3);
            body["prev_blob_sha256_hex"] = json!(hex::encode(prev_sha_v1));
            body["commitment_signer_roster_seq"] = json!(2);
            body["commitment_signature_b64"] =
                json!(BASE64_STANDARD.encode(bad_revoked_comm.signature.as_bytes()));
            resign_capability_claim_in_retrieve_json(&mut body);
        }
        body
    });
    let err_revoked_at_sign = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    assert!(
        err_revoked_at_sign.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "expected BLOB_ROLLBACK_DETECTED when signer device was Revoked at signer_roster_seq, got {err_revoked_at_sign:?}"
    );
    h.clear_mutator();
}

// ============================================================================
// Test 6: Pre-ADR-005 Legacy Uncommitted `rev > 1` Manifest Open & One-Time Backfill
// ============================================================================

#[tokio::test]
async fn t06_pre_adr005_legacy_uncommitted_rev_gt_1_manifest_open_and_one_time_backfill() {
    let h = M4Harness::start(100).await;
    // Alice starts as pre-Story-3 legacy user (no `identity init` yet!).
    let alice = h
        .create_actor("alice_t06", "dev_alice_t06", true, false)
        .await;

    // Create legacy unsigned workspace -> manifest at revision 1 (uncommitted).
    h.advance_totp();
    let code = h.totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([code.as_str(), alice.dev_passphrase.as_str()]);
    let ws_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Legacy Backfill Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json();
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();

    // Grant owner role via admin API (same as legacy flow) and bump uncommitted manifest to rev 7!
    let alice_sess = SessionStore::new(alice.config_dir.clone())
        .load_for_server(&h.proxy_url)
        .unwrap();
    h.advance_totp();
    let step_code = h.totp_code(&alice.totp_secret);
    let mut api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let dev_id = DeviceId::new(&alice.device_id).unwrap();
    let ks = EncryptedDeviceKeystore::load(
        &SessionStore::new(alice.config_dir.clone()).device_keystore_path(&dev_id),
    )
    .unwrap();
    let reg = PurgeRegistry::new();
    let kp = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    api.set_dpop_signer(dev_id.clone(), kp.clone());
    let step_resp = api
        .totp_verify(&alice_sess.access_token, &SecretText::new(&step_code))
        .await
        .unwrap();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let _ = api
        .assign_workspace_role(
            &alice_sess.access_token,
            Some(&step_resp.step_up_token),
            &ws_core,
            &veil_core::UserId::new(&alice.user_id).unwrap(),
            "owner",
        )
        .await;
    kp.purge_now();

    // Encrypt 6 docs in legacy unsigned mode -> uncommitted manifest reaches rev 7 (`current_blob_sha256 IS NULL`)!
    for idx in 1..=6 {
        let enc = h
            .encrypt_doc(
                &alice,
                &ws_id,
                &format!("/legacy_{idx}.txt"),
                format!("legacy-body-{idx}").as_bytes(),
            )
            .await
            .unwrap()
            .json();
        assert_eq!(enc["manifest_revision"], u64::try_from(idx + 1).unwrap());
    }

    // Confirm server STILL emits (None, None) for uncommitted rev-7 manifest!
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let raw_rec = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert!(raw_rec.current_blob_sha256.is_none());

    // Now Alice initializes signed identity & publishes WorkspaceAuthorityStatement[1] (upgrading workspace!).
    h.advance_totp();
    let id_code = h.totp_code(&alice.totp_secret);
    let mut id_in = ScriptedSecretInput::from_stdin_lines([
        id_code.as_str(),
        alice.dev_passphrase.as_str(),
        alice.root_passphrase.as_str(),
    ]);
    let _ = h
        .run_cli_no_storage(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "init",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut id_in,
        )
        .await
        .unwrap();

    // Publish WorkspaceAuthorityStatement[1] via `veil workspace add-member` (adding a second signed user)
    // or directly via root keystore? Use bob + `workspace rotate-wkek`? Wait: we want to test opening rev 7
    // BEFORE rotating, then backfilling rev 7 -> 8 via `veil encrypt`!
    // Publish genesis WorkspaceAuthorityStatement[1] with genesis_wk_version = 2 (pre-commitment migration window)
    // directly with Alice's signed root keystore so manifest stays at uncommitted rev 7!
    let store = SessionStore::new(alice.config_dir.clone());
    let alice_uid = veil_core::UserId::new(&alice.user_id).unwrap();
    let root_ks =
        veil_cli::EncryptedAccountRootKeystore::load(&store.root_keystore_path(&alice_uid))
            .unwrap();
    let rpk = root_ks.root_verifying_key().unwrap();
    let auth1 = root_ks
        .with_unlocked_signing_key(
            &SecretText::new(&alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |sk| {
                veil_crypto::sign_workspace_authority_statement(
                    veil_crypto::UnsignedWorkspaceAuthorityStatement {
                        workspace_id: ws_id.clone(),
                        authority_seq: 1,
                        genesis_wk_version: 2,
                        prev_hash: [0u8; 32],
                        issued_at: h.clock.now().timestamp(),
                        members: vec![veil_crypto::WorkspaceAuthorityMember {
                            user_id: alice.user_id.clone(),
                            role: veil_crypto::WorkspaceAuthorityRole::Owner,
                            member_root_pk: rpk.as_bytes().to_vec(),
                        }],
                        signer_user_id: alice.user_id.clone(),
                    },
                    sk,
                )
                .map_err(CliError::from)
            },
        )
        .unwrap();
    let kp2 = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    api.set_dpop_signer(dev_id.clone(), kp2.clone());
    h.advance_totp();
    let st_code = h.totp_code(&alice.totp_secret);
    let st_resp = api
        .totp_verify(&alice_sess.access_token, &SecretText::new(&st_code))
        .await
        .unwrap();
    api.append_workspace_authority(
        &alice_sess.access_token,
        Some(&st_resp.step_up_token),
        &ws_core,
        &veil_cli::WorkspaceAuthorityStatementInputDto::from_statement(&auth1),
    )
    .await
    .unwrap();
    kp2.purge_now();

    // 1. `veil list` MUST open uncommitted pre-ADR-005 rev 7 manifest cleanly (None/None emission invariant!).
    let list_res = h.list_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(list_res["manifest_revision"], 7);

    // 2. `veil workspace rotate-wkek` exits pre-commitment migration window (v1 -> v2) AND performs
    //    the one-time legacy backfill rev 7 -> rev 8 with `prev_blob_sha256 = [0u8; 32]`!
    h.advance_totp();
    let rot_code = h.totp_code(&alice.totp_secret);
    let mut rot_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), rot_code.as_str()]);
    let rot_res = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_res["new_wk_version"], 2);
    assert_eq!(rot_res["manifest_revision"], 8);

    // Verify server row is now committed at rev 8 with prev_blob_sha256 == [0u8; 32] and local pin == rev 8!
    let backfilled_rec = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(backfilled_rec.current_revision, 8);
    let sha_rev8 = backfilled_rec.current_blob_sha256.unwrap();
    assert_eq!(backfilled_rec.prev_blob_sha256, Some([0u8; 32]));

    // 3. Subsequent `veil encrypt` chains normally from rev 8 -> rev 9 (`prev_blob_sha256 == sha_rev8`)!
    let post_backfill = h
        .encrypt_doc(&alice, &ws_id, "/post_backfill_rev9.txt", b"committed-rev9")
        .await
        .unwrap()
        .json();
    assert_eq!(post_backfill["manifest_revision"], 9);

    let rev9_rec = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rev9_rec.current_revision, 9);
    assert_eq!(rev9_rec.prev_blob_sha256, Some(sha_rev8));

    let ws_store = WorkspaceStateStore::from_session_store(&store);
    let local_v2 = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    let man_pin = local_v2.security_pin.manifest_commitment_pin().unwrap();
    assert_eq!(man_pin.highest_revision, 9);
    assert_eq!(man_pin.last_commitment_authority_seq, Some(1));
    let _ = EncryptedWorkspaceManifest::from_bytes;
    let _ = PayloadKey::from_secret_buffer;
}

// ============================================================================
// Test 7: F18 `veil admin audit-checkpoint pin|verify|audit-verify` + WORM Anchors +
//         All Rollback/Tampering/Symlink/Non-Admin Tests
// ============================================================================

#[tokio::test]
async fn t07_admin_audit_checkpoint_pin_verify_worm_anchors_and_adversarial_rollbacks() {
    // Capture a signed audit checkpoint every 2 audited events!
    let h = M4Harness::start(2).await;
    let admin = h
        .create_actor("admin_t07", "dev_admin_t07", true, true)
        .await;
    let non_admin = h
        .create_actor("member_t07", "dev_member_t07", false, true)
        .await;

    // 1. Non-admin MUST fail closed with 403 Forbidden.
    h.advance_totp();
    let na_totp = h.totp_code(&non_admin.totp_secret);
    let mut na_in = ScriptedSecretInput::from_stdin_lines([
        non_admin.dev_passphrase.as_str(),
        na_totp.as_str(),
    ]);
    let na_err = h
        .run_cli_no_storage(
            &non_admin.config_dir,
            &[
                "--json",
                "admin",
                "audit-checkpoint",
                "verify",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut na_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(na_err, CliError::Server { status: 403, .. }),
        "non-admin must receive 403, got {na_err:?}"
    );

    // 2. Initial `veil admin audit-checkpoint pin --json` writes 0o600 local pin with zero secret leakage.
    h.advance_totp();
    let pin_totp = h.totp_code(&admin.totp_secret);
    let mut pin_in =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), pin_totp.as_str()]);
    let pin_out = h
        .run_cli_no_storage(
            &admin.config_dir,
            &[
                "--json",
                "admin",
                "audit-checkpoint",
                "pin",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut pin_in,
        )
        .await
        .unwrap();
    assert!(!pin_out.stdout.contains(&admin.dev_passphrase));
    assert!(!pin_out.stdout.contains(&pin_totp));
    let pin_json = pin_out.json();
    assert_eq!(pin_json["status"], "pinned");
    assert_eq!(pin_json["pin_updated"], true);
    let cp1_id = pin_json["verified_checkpoint_id"].as_u64().unwrap();
    assert!(cp1_id >= 1);

    let pin_path = admin.config_dir.join(AUDIT_CHECKPOINT_PIN_FILENAME);
    assert!(pin_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&pin_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "audit checkpoint pin file must be 0o600");
    }

    // Export cp1 in ALL 3 anchor formats (`SignedAuditCheckpoint` WORM JSON, `AuditCheckpointDto` JSON, `AuditCheckpointPinFile` JSON).
    let pin1_bytes = fs::read(&pin_path).unwrap();
    let pin1_struct: AuditCheckpointPinFile = serde_json::from_slice(&pin1_bytes).unwrap();
    let dto1: AuditCheckpointDto = pin1_struct.last_verified_checkpoint.clone().unwrap();
    let signed1: SignedAuditCheckpoint =
        veil_cli::commands::admin::audit_checkpoint_dto_to_signed(&dto1).unwrap();

    let worm_anchor_path = h.work_dir.path().join("worm_anchor.json");
    let dto_anchor_path = h.work_dir.path().join("dto_anchor.json");
    let pin_anchor_path = h.work_dir.path().join("pin_anchor.json");
    fs::write(&worm_anchor_path, serde_json::to_vec(&signed1).unwrap()).unwrap();
    fs::write(&dto_anchor_path, serde_json::to_vec(&dto1).unwrap()).unwrap();
    fs::write(&pin_anchor_path, &pin1_bytes).unwrap();

    // 3. Generate additional audited events so server checkpoints advance further!
    let _ = h.create_workspace(&admin, "Audit Events Vault").await;

    // 4. Verify with `--no-update-pin` first: succeeds and leaves pin file at cp1!
    h.advance_totp();
    let v_totp = h.totp_code(&admin.totp_secret);
    let mut v_in =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), v_totp.as_str()]);
    let v_ro = h
        .run_cli_no_storage(
            &admin.config_dir,
            &[
                "--json",
                "admin",
                "audit-checkpoint",
                "verify",
                "--no-update-pin",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut v_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(v_ro["pin_updated"], false);
    assert!(v_ro["verified_checkpoint_id"].as_u64().unwrap() > cp1_id);
    assert_eq!(fs::read(&pin_path).unwrap(), pin1_bytes);

    // 5. Verify against ALL 3 external `--anchor-file` formats using both `audit-checkpoint verify` and `audit-verify`!
    for (idx, anchor_path) in [&worm_anchor_path, &dto_anchor_path, &pin_anchor_path]
        .iter()
        .enumerate()
    {
        h.advance_totp();
        let t = h.totp_code(&admin.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
        let cmd_args: Vec<&str> = if idx == 1 {
            vec![
                "--json",
                "admin",
                "audit-verify",
                "--anchor-file",
                anchor_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ]
        } else {
            vec![
                "--json",
                "admin",
                "audit-checkpoint",
                "verify",
                "--anchor-file",
                anchor_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ]
        };
        let out = h
            .run_cli_no_storage(&admin.config_dir, &cmd_args, &mut inp)
            .await
            .unwrap()
            .json();
        assert_eq!(out["status"], "verified");
        assert_eq!(out["external_anchor_checkpoint_id"], cp1_id);
    }

    // Snapshot latest advanced pin bytes on disk — every subsequent rollback MUST leave it byte-for-byte unchanged!
    let pin_advanced_bytes = fs::read(&pin_path).unwrap();
    let pin_advanced: AuditCheckpointPinFile = serde_json::from_slice(&pin_advanced_bytes).unwrap();
    assert!(pin_advanced.last_verified_checkpoint_id > cp1_id);

    // Generate one more checkpoint so `chain_entries_segment` & `checkpoints` are non-empty during adversarial tests.
    let _ = h.create_workspace(&admin, "Audit Events Vault 2").await;

    // 6. Adversarial Rollback & Tampering Matrix (all 9 mutations -> ERR_AUDIT_ROLLBACK_DETECTED + ZERO pin mutation!).
    let attacks: Vec<(&str, AuditAttackMutator)> = vec![
        (
            "checkpoint_id_rewind",
            Box::new(|b: &mut Value| {
                b["latest_checkpoint"]["checkpoint_id"] = json!(1);
                if let Some(arr) = b["checkpoints"].as_array_mut() {
                    arr.truncate(1);
                }
            }),
        ),
        (
            "checkpoint_hash_mismatch_at_anchor",
            Box::new(|b: &mut Value| {
                b["anchor_checkpoint"]["checkpoint_hash_hex"] = json!("ff".repeat(32));
            }),
        ),
        (
            "head_seq_regressed",
            Box::new(|b: &mut Value| {
                b["head_seq"] = json!(1);
            }),
        ),
        (
            "anchor_head_entry_hash_mismatch",
            Box::new(|b: &mut Value| {
                b["anchor_head_entry_hash_hex"] = json!("aa".repeat(32));
            }),
        ),
        (
            "mutated_chain_entry_metadata",
            Box::new(|b: &mut Value| {
                if let Some(first) = b["chain_entries_segment"]
                    .as_array_mut()
                    .and_then(|a| a.first_mut())
                {
                    first["metadata_json"] = json!({"tampered_by_db_writer": true});
                }
            }),
        ),
        (
            "deleted_chain_entry_sequence_gap",
            Box::new(|b: &mut Value| {
                if let Some(arr) = b["chain_entries_segment"].as_array_mut()
                    && !arr.is_empty()
                {
                    arr.remove(0);
                }
            }),
        ),
        (
            "forged_checkpoint_signature",
            Box::new(|b: &mut Value| {
                b["latest_checkpoint"]["signature_b64"] =
                    json!(BASE64_STANDARD.encode([0x42u8; 64]));
            }),
        ),
        (
            "broken_prev_checkpoint_hash_link",
            Box::new(|b: &mut Value| {
                if let Some(last) = b["checkpoints"].as_array_mut().and_then(|a| a.last_mut()) {
                    last["prev_checkpoint_hash_hex"] = json!("de".repeat(32));
                }
            }),
        ),
        (
            "swapped_checkpoint_verifying_key",
            Box::new(|b: &mut Value| {
                let other_sk =
                    veil_crypto::Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
                let other_vk = other_sk.verifying_key().unwrap();
                b["checkpoint_verifying_key_b64"] =
                    json!(BASE64_STANDARD.encode(other_vk.as_bytes()));
            }),
        ),
    ];

    for (label, mutate) in attacks {
        let mutate_arc = Arc::new(mutate);
        h.set_mutator(move |method, path, mut body| {
            if method == "GET" && path == "/v1/admin/audit-log/checkpoint" {
                mutate_arc(&mut body);
            }
            body
        });
        h.advance_totp();
        let t = h.totp_code(&admin.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
        let err = h
            .run_cli_no_storage(
                &admin.config_dir,
                &[
                    "--json",
                    "admin",
                    "audit-checkpoint",
                    "verify",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap_err();
        assert!(
            err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED),
            "attack `{label}` must return ERR_AUDIT_ROLLBACK_DETECTED, got {err:?}"
        );
        assert_eq!(
            fs::read(&pin_path).unwrap(),
            pin_advanced_bytes,
            "attack `{label}` MUST leave local pin file byte-for-byte unchanged!"
        );
    }
    h.clear_mutator();

    // 7. Unix O_NOFOLLOW symlink trap on `--pin-file` and `--anchor-file` MUST fail closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sentinel_target = h.work_dir.path().join("symlink_sentinel.txt");
        fs::write(&sentinel_target, b"DO-NOT-OVERWRITE").unwrap();
        let symlink_pin = h.work_dir.path().join("evil_pin_link.json");
        symlink(&sentinel_target, &symlink_pin).unwrap();

        h.advance_totp();
        let t = h.totp_code(&admin.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
        let err_sym_pin = h
            .run_cli_no_storage(
                &admin.config_dir,
                &[
                    "--json",
                    "admin",
                    "audit-checkpoint",
                    "pin",
                    "--pin-file",
                    symlink_pin.to_str().unwrap(),
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_sym_pin, CliError::Config(_)),
            "symlink --pin-file must fail closed with Config, got {err_sym_pin:?}"
        );
        assert_eq!(fs::read(&sentinel_target).unwrap(), b"DO-NOT-OVERWRITE");

        let symlink_anchor = h.work_dir.path().join("evil_anchor_link.json");
        symlink(&worm_anchor_path, &symlink_anchor).unwrap();
        h.advance_totp();
        let t = h.totp_code(&admin.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
        let err_sym_anchor = h
            .run_cli_no_storage(
                &admin.config_dir,
                &[
                    "--json",
                    "admin",
                    "audit-checkpoint",
                    "verify",
                    "--anchor-file",
                    symlink_anchor.to_str().unwrap(),
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_sym_anchor, CliError::Config(_)),
            "symlink --anchor-file must fail closed with Config, got {err_sym_anchor:?}"
        );
    }

    // Round-1 [H-2]: Multi-page `fetch_paginated_audit_checkpoint_snapshot` with tiny page bounds
    // (`limit=2`, `checkpoints_limit=1`) stitches all entries & checkpoints across multiple HTTP
    // pages and passes strict genesis + anchor verification!
    {
        let admin_sess = SessionStore::new(admin.config_dir.clone())
            .load_for_server(&h.proxy_url)
            .unwrap();
        h.advance_totp();
        let step_code = h.totp_code(&admin.totp_secret);
        let mut api = VeilApiClient::new(&h.proxy_url)
            .unwrap()
            .with_clock(h.cli_clock());
        let dev_id = DeviceId::new(&admin.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(
            &SessionStore::new(admin.config_dir.clone()).device_keystore_path(&dev_id),
        )
        .unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&admin.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(dev_id, kp.clone());
        let step_resp = api
            .totp_verify(&admin_sess.access_token, &SecretText::new(&step_code))
            .await
            .unwrap();
        h.counters.reset();
        let stitched = veil_cli::fetch_paginated_audit_checkpoint_snapshot(
            &api,
            &admin_sess.access_token,
            Some(&step_resp.step_up_token),
            None,
            None,
            None,
            2,
            1,
        )
        .await
        .expect("H-2 multi-page audit checkpoint fetch must stitch cleanly");
        kp.purge_now();
        assert!(!stitched.has_more_entries);
        assert!(!stitched.has_more_checkpoints);
        assert!(
            h.counters.get_audit_checkpoint.load(Ordering::SeqCst) >= 3,
            "expected multi-page fetch (>= 3 requests with limit=2, checkpoints_limit=1)"
        );
        let vk_bytes = BASE64_STANDARD
            .decode(&stitched.checkpoint_verifying_key_b64)
            .unwrap();
        let vk = veil_crypto::Ed25519VerifyingKey::try_from_slice(&vk_bytes).unwrap();
        veil_cli::verify_audit_checkpoint_snapshot_against_anchor(&stitched, &vk, None)
            .expect("H-2 stitched multi-page snapshot must pass genesis verification");
    }

    let _ = CapabilityClaimsDto::canonical_signing_bytes;
}

// ============================================================================
// Test 8: Iteration 2 Regressions — Offline Owner Rotate -> Editor Encrypt ->
//         Pinned Viewer Read (Finding 2), Share Security Propagation (Finding 3),
//         & Commit Response Pin-Poisoning Defense (Finding 4a)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn t08_iter2_offline_rotate_then_editor_encrypt_share_security_and_commit_poisoning() {
    let h = M4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t08", "dev_alice_t08", true, true)
        .await;
    let bob = h.create_actor("bob_t08", "dev_bob_t08", false, true).await;
    let carol = h
        .create_actor("carol_t08", "dev_carol_t08", false, true)
        .await;

    let ws_json = h.create_workspace(&alice, "Offline Rotation Vault").await;
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    h.add_member(&alice, &ws_id, &bob, "editor").await;
    h.add_member(&alice, &ws_id, &carol, "viewer").await;

    // 1. Finding 2: Carol (Viewer) pins workspace at rev=1, wk_version=1 BEFORE Alice rotates!
    let carol_initial = h.list_ws(&carol, &ws_id).await.unwrap().json();
    assert_eq!(carol_initial["manifest_revision"], 1);

    // Alice (Owner) runs `rotate-wkek` -> rev=2, wk_version=2 (signed by Alice Owner + WkekEpochCommitment[2]).
    h.advance_totp();
    let rot_totp = h.totp_code(&alice.totp_secret);
    let mut rot_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), rot_totp.as_str()]);
    let rot_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_json["new_wk_version"], 2);
    assert_eq!(rot_json["manifest_revision"], 2);

    // Bob (Editor) runs `veil encrypt` -> rev=3, wk_version=2 (manifest commitment signed by Bob Editor!).
    let bob_enc = h
        .encrypt_doc(
            &bob,
            &ws_id,
            "/docs/bob_v2.txt",
            b"written-by-bob-after-rotate",
        )
        .await
        .unwrap()
        .json();
    assert_eq!(bob_enc["manifest_revision"], 3);

    // Carol (still pinned at rev=1, wk_version=1!) runs `veil list` -> MUST SUCCEED!
    let carol_after = h.list_ws(&carol, &ws_id).await.unwrap().json();
    assert_eq!(carol_after["manifest_revision"], 3);
    assert_eq!(carol_after["entries"].as_array().unwrap().len(), 1);

    // 2. Finding 3: Tampered/stripped capability response on initial `ephemeral_retrieve_verified`
    //    for `res_workspace_manifest` during `veil share` MUST fail closed (NOT silently return Ok(false))!
    let restricted_in = h.work_dir.path().join("restricted_t08.bin");
    fs::write(&restricted_in, b"restricted-t08").unwrap();
    h.advance_totp();
    let r_totp = h.totp_code(&alice.totp_secret);
    let mut r_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), r_totp.as_str()]);
    let enc_restricted = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                restricted_in.to_str().unwrap(),
                "--virtual-path",
                "/docs/restricted_t08.md",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut r_in,
        )
        .await
        .unwrap()
        .json();
    let restricted_res_id = enc_restricted["resource_id"].as_str().unwrap().to_owned();

    // Strip `current_revision` from manifest retrieve response while leaving capability claim intact -> desync!
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            body.as_object_mut().unwrap().remove("current_revision");
        }
        body
    });
    h.advance_totp();
    let sh_totp = h.totp_code(&alice.totp_secret);
    let mut sh_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), sh_totp.as_str()]);
    let err_share = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &restricted_res_id,
                "--recipient-user",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut sh_in,
        )
        .await
        .unwrap_err();
    assert!(
        err_share.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "tampered manifest retrieve during `veil share` must fail closed with MANIFEST_ROLLBACK_DETECTED, got {err_share:?}"
    );
    h.clear_mutator();

    // 3. Finding 4a: Compromised server returning poisoned `current_revision = u64::MAX` on
    //    `POST /v1/workspaces/{ws}/resources/res_workspace_manifest/commitment` MUST fail closed,
    //    leave Alice's local pin UNPOISONED, and NOT delete the old live manifest blob!
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let alice_ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let pin_before = alice_ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin
        .manifest_commitment_pin()
        .unwrap()
        .clone();
    let old_live_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_live_path = ReplayMockDavState::blob_path(&ws_id, &old_live_blob);

    h.set_mutator(move |method, path, mut body| {
        if method == "POST" && path.ends_with("/commitment") {
            body["current_revision"] = json!(u64::MAX);
        }
        body
    });
    let err_poison = h
        .encrypt_doc(&alice, &ws_id, "/docs/poisoned.txt", b"poison-test")
        .await
        .unwrap_err();
    assert!(
        err_poison.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "poisoned commit response must fail closed with MANIFEST_ROLLBACK_DETECTED, got {err_poison:?}"
    );
    h.clear_mutator();

    let pin_after = alice_ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin
        .manifest_commitment_pin()
        .unwrap()
        .clone();
    assert_eq!(
        pin_after, pin_before,
        "local manifest pin MUST NOT be poisoned by bogus commit response"
    );
    assert!(
        h.dav.lock().blobs.contains_key(&old_live_path),
        "old live manifest blob MUST NOT be deleted when commit response verification fails"
    );
}

// ============================================================================
// Test 9: Iteration 2 Regressions — Admin Audit Checkpoint Same-ID Anchor
//         Forgery (Finding 5), Unanchored Genesis Truncation (Finding 6),
//         & Format 3 Anchor Verifying Key Mismatch (Finding 7)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn t09_iter2_admin_audit_checkpoint_same_id_forgery_unanchored_genesis_and_vk_mismatch() {
    let h = M4Harness::start(2).await;
    let admin = h
        .create_actor("admin_t09", "dev_admin_t09", true, true)
        .await;
    // Generate extra checkpoints so we have >= 2 checkpoints and >= 4 audit log entries.
    let _ = h.create_workspace(&admin, "Audit T09 Vault").await;

    let pin_path = admin.config_dir.join(AUDIT_CHECKPOINT_PIN_FILENAME);
    assert!(
        !pin_path.exists(),
        "precondition: no local pin exists before initial unanchored genesis pin"
    );

    // 1. Finding 6: Unanchored initial `pin` MUST reject omitted/truncated chain_entries_segment,
    //    omitted/non-genesis checkpoints, and spurious server-injected anchor fields, creating ZERO pin file!
    let genesis_attacks: Vec<(&str, AuditAttackMutator)> = vec![
        (
            "empty_chain_entries_segment",
            Box::new(|b: &mut Value| {
                b["chain_entries_segment"] = json!([]);
            }),
        ),
        (
            "prefix_truncated_chain_entries_segment",
            Box::new(|b: &mut Value| {
                if let Some(arr) = b["chain_entries_segment"].as_array_mut()
                    && arr.len() > 1
                {
                    let last = arr.pop().unwrap();
                    *arr = vec![last];
                }
            }),
        ),
        (
            "empty_checkpoints_with_latest_present",
            Box::new(|b: &mut Value| {
                b["checkpoints"] = json!([]);
            }),
        ),
        (
            "non_genesis_checkpoints_dropping_cp1",
            Box::new(|b: &mut Value| {
                if let Some(arr) = b["checkpoints"].as_array_mut()
                    && arr.len() > 1
                {
                    arr.remove(0);
                }
            }),
        ),
        (
            "spurious_anchor_fields_on_unanchored_fetch",
            Box::new(|b: &mut Value| {
                let latest = b["latest_checkpoint"].clone();
                let hash = latest["head_entry_hash_hex"].clone();
                b["anchor_checkpoint"] = latest;
                b["anchor_head_entry_hash_hex"] = hash;
                b["chain_entries_segment"] = json!([]);
            }),
        ),
    ];

    for (label, mutate) in genesis_attacks {
        let mutate_arc = Arc::new(mutate);
        h.set_mutator(move |method, path, mut body| {
            if method == "GET" && path == "/v1/admin/audit-log/checkpoint" {
                mutate_arc(&mut body);
            }
            body
        });
        h.advance_totp();
        let t = h.totp_code(&admin.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
        let err = h
            .run_cli_no_storage(
                &admin.config_dir,
                &[
                    "--json",
                    "admin",
                    "audit-checkpoint",
                    "pin",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap_err();
        assert!(
            err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED),
            "unanchored attack `{label}` must fail closed with ERR_AUDIT_ROLLBACK_DETECTED, got {err:?}"
        );
        assert!(
            !pin_path.exists(),
            "unanchored attack `{label}` MUST NOT create local pin file on disk!"
        );
    }
    h.clear_mutator();

    // Now perform a genuine unanchored initial `pin` -> succeeds!
    h.advance_totp();
    let pin_totp = h.totp_code(&admin.totp_secret);
    let mut pin_in =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), pin_totp.as_str()]);
    let pin_out = h
        .run_cli_no_storage(
            &admin.config_dir,
            &[
                "--json",
                "admin",
                "audit-checkpoint",
                "pin",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut pin_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(pin_out["status"], "pinned");
    let pin_bytes_before = fs::read(&pin_path).unwrap();
    let pin_struct: AuditCheckpointPinFile = serde_json::from_slice(&pin_bytes_before).unwrap();
    let dto_pinned: AuditCheckpointDto = pin_struct.last_verified_checkpoint.clone().unwrap();
    let signed_pinned: SignedAuditCheckpoint =
        veil_cli::commands::admin::audit_checkpoint_dto_to_signed(&dto_pinned).unwrap();

    // 2. Finding 5: Same-ID (`pin_id == ext_id`) forged external anchors across Format 1 (WORM),
    //    Format 2 (DTO), and Format 3 (summary-only pin) MUST ALL fail closed with
    //    ERR_AUDIT_ROLLBACK_DETECTED and ZERO pin mutation!
    let mut forged_anchors: Vec<(&str, Vec<u8>)> = Vec::new();

    // Format 1 WORM forgeries (copying valid checkpoint_id, head_seq, head_entry_hash, checkpoint_hash!):
    {
        let mut s = signed_pinned.clone();
        s.signature = veil_crypto::Ed25519Signature::from_bytes([0u8; 64]);
        forged_anchors.push(("worm_corrupted_signature", serde_json::to_vec(&s).unwrap()));
    }
    {
        let mut s = signed_pinned.clone();
        s.signer_key_id = "forged-key".to_owned();
        forged_anchors.push((
            "worm_corrupted_signer_key_id",
            serde_json::to_vec(&s).unwrap(),
        ));
    }
    {
        let mut s = signed_pinned.clone();
        s.prev_checkpoint_hash = [0xffu8; 32];
        forged_anchors.push((
            "worm_corrupted_prev_checkpoint_hash",
            serde_json::to_vec(&s).unwrap(),
        ));
    }
    {
        let mut s = signed_pinned.clone();
        s.captured_at_micros = 0;
        forged_anchors.push((
            "worm_corrupted_captured_at_micros",
            serde_json::to_vec(&s).unwrap(),
        ));
    }
    {
        let mut s = signed_pinned.clone();
        s.format_version = 99;
        forged_anchors.push((
            "worm_corrupted_format_version",
            serde_json::to_vec(&s).unwrap(),
        ));
    }
    {
        let mut s = signed_pinned.clone();
        s.pq_signature = Some(vec![0xde, 0xad]);
        forged_anchors.push((
            "worm_corrupted_pq_signature",
            serde_json::to_vec(&s).unwrap(),
        ));
    }

    // Format 2 DTO forgeries:
    {
        let mut d = dto_pinned.clone();
        d.signature_b64 = BASE64_STANDARD.encode([0x22u8; 64]);
        forged_anchors.push(("dto_corrupted_signature", serde_json::to_vec(&d).unwrap()));
    }
    {
        let mut d = dto_pinned.clone();
        d.signer_key_id = "forged-dto-key".to_owned();
        forged_anchors.push((
            "dto_corrupted_signer_key_id",
            serde_json::to_vec(&d).unwrap(),
        ));
    }

    // Format 3 summary-only pin forgery (same checkpoint_id/head_seq/hashes, wrong signer_key_id):
    {
        let mut p = pin_struct.clone();
        p.last_verified_checkpoint = None;
        p.signer_key_id = "forged-summary-key".to_owned();
        forged_anchors.push((
            "pin_summary_corrupted_signer_key_id",
            serde_json::to_vec(&p).unwrap(),
        ));
    }

    for (label, anchor_bytes) in forged_anchors {
        let anchor_file = h.work_dir.path().join(format!("forged_{label}.json"));
        fs::write(&anchor_file, &anchor_bytes).unwrap();
        h.advance_totp();
        let t = h.totp_code(&admin.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
        let err = h
            .run_cli_no_storage(
                &admin.config_dir,
                &[
                    "--json",
                    "admin",
                    "audit-checkpoint",
                    "verify",
                    "--anchor-file",
                    anchor_file.to_str().unwrap(),
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap_err();
        assert!(
            err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED),
            "same-id forged anchor `{label}` must fail closed with ERR_AUDIT_ROLLBACK_DETECTED, got {err:?}"
        );
        assert_eq!(
            fs::read(&pin_path).unwrap(),
            pin_bytes_before,
            "same-id forged anchor `{label}` MUST leave local pin byte-for-byte unchanged!"
        );
    }

    // 3. Finding 7: Format 3 `--anchor-file` with mismatched `checkpoint_verifying_key_b64` MUST fail
    //    closed with ERR_AUDIT_ROLLBACK_DETECTED BOTH when `--pin-file` is present AND when
    //    `--verifying-key-b64` is supplied without a local pin!
    let rogue_sk = veil_crypto::Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
    let rogue_vk_b64 = BASE64_STANDARD.encode(rogue_sk.verifying_key().unwrap().as_bytes());
    let mut bad_vk_pin_anchor = pin_struct.clone();
    bad_vk_pin_anchor.checkpoint_verifying_key_b64 = rogue_vk_b64;
    let bad_vk_anchor_path = h.work_dir.path().join("format3_bad_vk_anchor.json");
    fs::write(
        &bad_vk_anchor_path,
        serde_json::to_vec(&bad_vk_pin_anchor).unwrap(),
    )
    .unwrap();

    // 3a: With existing local `--pin-file` present:
    h.advance_totp();
    let t = h.totp_code(&admin.totp_secret);
    let mut inp =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
    let err_vk_with_pin = h
        .run_cli_no_storage(
            &admin.config_dir,
            &[
                "--json",
                "admin",
                "audit-checkpoint",
                "verify",
                "--anchor-file",
                bad_vk_anchor_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap_err();
    assert!(
        err_vk_with_pin.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED),
        "Format 3 anchor VK mismatch with local pin must fail closed with ERR_AUDIT_ROLLBACK_DETECTED, got {err_vk_with_pin:?}"
    );
    assert_eq!(fs::read(&pin_path).unwrap(), pin_bytes_before);

    // 3b: Without local pin, using explicit `--verifying-key-b64` (legitimate server VK):
    let absent_pin_path = h.work_dir.path().join("nonexistent_pin_t09.json");
    h.advance_totp();
    let t = h.totp_code(&admin.totp_secret);
    let mut inp =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
    let err_vk_with_flag = h
        .run_cli_no_storage(
            &admin.config_dir,
            &[
                "--json",
                "admin",
                "audit-checkpoint",
                "verify",
                "--pin-file",
                absent_pin_path.to_str().unwrap(),
                "--verifying-key-b64",
                &pin_struct.checkpoint_verifying_key_b64,
                "--anchor-file",
                bad_vk_anchor_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
        .unwrap_err();
    assert!(
        err_vk_with_flag.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED),
        "Format 3 anchor VK mismatch with --verifying-key-b64 must fail closed with ERR_AUDIT_ROLLBACK_DETECTED, got {err_vk_with_flag:?}"
    );
    assert!(
        !absent_pin_path.exists(),
        "failed VK cross-check must not create pin file"
    );
}

// ============================================================================
// Test 10: Iteration 3 Regressions — GET /wkek-commitment?wk_version=2 Fallback
//          Offline Workflow & Retry-Path Forged KV Bump + Forged WKEK Rejection
// ============================================================================

#[tokio::test]
async fn t10_iter3_wkek_fallback_offline_and_retry_forged_kv_rejected() {
    // ------------------------------------------------------------------------
    // Part (a): Inline `wkek_commitment` stripped from `/envelopes/retrieve` ->
    //           `GET /v1/workspaces/{ws}/wkek-commitment?wk_version=2` fallback
    //           verifies WKEK(v2) cryptographically and passes verified
    //           `head_commitment` to `verify_fetched_blob_commitment_sync` so
    //           offline Carol (pinned rev=1, kv=1) succeeds after Owner
    //           rotate-wkek (rev=2, kv=2) + Editor encrypt (rev=3, kv=2)!
    // ------------------------------------------------------------------------
    {
        let h = M4Harness::start(100).await;
        let alice = h
            .create_actor("alice_t10a", "dev_alice_t10a", true, true)
            .await;
        let bob = h
            .create_actor("bob_t10a", "dev_bob_t10a", false, true)
            .await;
        let carol = h
            .create_actor("carol_t10a", "dev_carol_t10a", false, true)
            .await;

        let ws_json = h.create_workspace(&alice, "Iter3 Fallback Vault").await;
        let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
        let ws_core = WorkspaceId::new(&ws_id).unwrap();
        h.add_member(&alice, &ws_id, &bob, "editor").await;
        h.add_member(&alice, &ws_id, &carol, "viewer").await;

        // Pin Carol at (rev=1, kv=1).
        let carol_initial = h.list_ws(&carol, &ws_id).await.unwrap().json();
        assert_eq!(carol_initial["manifest_revision"], 1);
        let carol_ws_store =
            WorkspaceStateStore::from_session_store(&SessionStore::new(carol.config_dir.clone()));
        let carol_pin_before = carol_ws_store
            .load_optional_v2(&ws_core)
            .unwrap()
            .unwrap()
            .security_pin
            .manifest_commitment_pin()
            .unwrap()
            .clone();
        assert_eq!(carol_pin_before.highest_revision, 1);
        assert_eq!(carol_pin_before.last_key_version, Some(1));

        // Alice rotates WKEK (rev=2, kv=2), then Bob (Editor) encrypts a doc (rev=3, kv=2).
        h.advance_totp();
        let rot_totp = h.totp_code(&alice.totp_secret);
        let mut rot_in = ScriptedSecretInput::from_stdin_lines([
            alice.dev_passphrase.as_str(),
            rot_totp.as_str(),
        ]);
        let rot_json = h
            .run_cli(
                &alice.config_dir,
                &[
                    "--json",
                    "workspace",
                    "rotate-wkek",
                    "--workspace-id",
                    &ws_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut rot_in,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(rot_json["new_wk_version"], 2);
        assert_eq!(rot_json["manifest_revision"], 2);

        let bob_enc = h
            .encrypt_doc(
                &bob,
                &ws_id,
                "/docs/bob_fallback_v2.txt",
                b"written-after-rotate",
            )
            .await
            .unwrap()
            .json();
        assert_eq!(bob_enc["manifest_revision"], 3);

        // Strip inline `wkek_commitment` from POST /v1/keys/envelopes/retrieve for res_workspace_manifest!
        h.counters.reset();
        let inline_stripped = Arc::new(AtomicUsize::new(0));
        let inline_stripped_cb = Arc::clone(&inline_stripped);
        h.set_mutator(move |method, path, mut body| {
            if method == "POST"
                && path == "/v1/keys/envelopes/retrieve"
                && body["resource_id"].as_str() == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
                && body
                    .as_object_mut()
                    .unwrap()
                    .remove("wkek_commitment")
                    .is_some()
            {
                inline_stripped_cb.fetch_add(1, Ordering::SeqCst);
            }
            body
        });

        let carol_after = h.list_ws(&carol, &ws_id).await.unwrap().json();
        h.clear_mutator();

        assert_eq!(carol_after["manifest_revision"], 3);
        assert_eq!(carol_after["entries"].as_array().unwrap().len(), 1);
        assert!(
            inline_stripped.load(Ordering::SeqCst) >= 1,
            "inline wkek_commitment MUST have been stripped from retrieve response"
        );
        assert!(
            h.counters.get_wkek_commitment_v2.load(Ordering::SeqCst) >= 1,
            "GET /wkek-commitment?wk_version=2 fallback MUST have executed"
        );
        let carol_pin_after = carol_ws_store
            .load_optional_v2(&ws_core)
            .unwrap()
            .unwrap()
            .security_pin
            .manifest_commitment_pin()
            .unwrap()
            .clone();
        assert_eq!(carol_pin_after.highest_revision, 3);
        assert_eq!(carol_pin_after.last_key_version, Some(2));
    }

    // ------------------------------------------------------------------------
    // Part (b): `update_workspace_manifest_with_retry` `409 COMMITMENT_CONFLICT`
    //           forged `kv=2, rev=3` + forged `wkek_commitment` retry attack!
    //           Uses a REAL `WKEK(v1)`-sealed `rev=3` manifest blob (sealed by
    //           the colluding Editor who genuinely holds `WKEK(v1)`) + REAL
    //           Ed25519 Editor `BlobFreshnessCommitment` (`prev_blob_sha256 != 0`)
    //           so the attack would bypass Iter 2 verification and decrypt cleanly
    //           on Iter 2 code, while Iter 3 rejects fail-closed with
    //           `ERR_COMMITMENT_CONFLICT` strictly BEFORE fetching/decrypting!
    // ------------------------------------------------------------------------
    {
        let h = M4Harness::start(100).await;
        let alice = h
            .create_actor("alice_t10b", "dev_alice_t10b", true, true)
            .await;
        let editor = h
            .create_actor("editor_t10b", "dev_editor_t10b", false, true)
            .await;

        let ws_json = h.create_workspace(&alice, "Iter3 Retry Attack Vault").await;
        let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
        let ws_core = WorkspaceId::new(&ws_id).unwrap();
        let crypto_ws_id = ws_core.to_crypto_id().unwrap();
        h.add_member(&alice, &ws_id, &editor, "editor").await;

        // Pin Alice at (rev=1, kv=1).
        let alice_initial = h.list_ws(&alice, &ws_id).await.unwrap().json();
        assert_eq!(alice_initial["manifest_revision"], 1);
        let alice_ws_store =
            WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
        let pin_before = alice_ws_store
            .load_optional_v2(&ws_core)
            .unwrap()
            .unwrap()
            .security_pin
            .manifest_commitment_pin()
            .unwrap()
            .clone();
        assert_eq!(pin_before.highest_revision, 1);
        assert_eq!(pin_before.last_key_version, Some(1));

        let man_v1_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let man_v1_path = ReplayMockDavState::blob_path(&ws_id, &man_v1_blob);
        let man_v1_bytes = h.dav.lock().blobs.get(&man_v1_path).unwrap().bytes.clone();

        // Colluding Editor legitimately unwraps WKEK(v1), opens `man_v1_bytes`, bumps
        // inner manifest revision twice (1 -> 3), and seals under WKEK(v1) into a fresh blob!
        let ed_store = SessionStore::new(editor.config_dir.clone());
        let mut ed_sess = ed_store.load_for_server(&h.proxy_url).unwrap();
        let ed_dev_id = DeviceId::new(&editor.device_id).unwrap();
        let ed_ks =
            EncryptedDeviceKeystore::load(&ed_store.device_keystore_path(&ed_dev_id)).unwrap();
        let ed_reg = PurgeRegistry::new();
        let ed_kp = ed_reg.register_secret(
            ed_ks
                .unlock(&SecretText::new(&editor.dev_passphrase), &ed_reg)
                .unwrap(),
        );
        let mut ed_api = VeilApiClient::new(&h.server_url)
            .unwrap()
            .with_clock(h.cli_clock());
        ed_api.set_dpop_signer(ed_dev_id.clone(), ed_kp.clone());
        h.advance_totp();
        let ed_step_code = h.totp_code(&editor.totp_secret);
        let ed_step = ed_api
            .totp_verify(&ed_sess.access_token, &SecretText::new(&ed_step_code))
            .await
            .unwrap();
        ed_sess.step_up_token = Some(ed_step.step_up_token);

        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let ed_retrieved = ephemeral_retrieve_verified(
            &ed_api,
            &ed_store,
            &ed_sess,
            None,
            &ws_core,
            &manifest_res_id,
            &ed_dev_id,
            None,
            h.clock.now(),
        )
        .await
        .unwrap();
        let unlocked = verify_and_unlock_workspace_epoch(
            &ed_api,
            &ed_store,
            &ed_sess,
            &ws_core,
            &ed_dev_id,
            ed_retrieved,
            &ed_kp,
            &ed_reg,
            None,
            EpochVerificationMode::ReadOnlyUnwrap,
            false,
            false,
            h.clock.now(),
            MemoryLockPolicy::NoLock,
        )
        .await
        .unwrap();
        let enc_v1 = EncryptedWorkspaceManifest::from_bytes(&man_v1_bytes).unwrap();
        let mut forged_manifest = unlocked
            .wkek_key_handle
            .with_lock(|key| enc_v1.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT))
            .unwrap();
        let ts1 = h.clock.now().max(forged_manifest.created_at);
        forged_manifest.bump_revision(ts1).unwrap();
        let ts2 = ts1 + chrono::TimeDelta::seconds(1);
        forged_manifest.bump_revision(ts2).unwrap();
        assert_eq!(forged_manifest.revision, 3);
        let forged_rev3_bytes = unlocked
            .wkek_key_handle
            .with_lock(|key| {
                EncryptedWorkspaceManifest::seal(
                    &crypto_ws_id,
                    &forged_manifest,
                    unlocked.manifest_cipher,
                    key,
                    WORKSPACE_MANIFEST_AAD_CONTEXT,
                )
                .unwrap()
                .to_bytes()
            })
            .unwrap();
        unlocked.wkek_key_handle.purge_now();
        unlocked.wkek_buf_handle.purge_now();
        ed_kp.purge_now();

        let forged_rev3_blob = OpaqueBlobName::random();
        let forged_rev3_sha: [u8; 32] = Sha256::digest(&forged_rev3_bytes).into();
        let forged_dav_path = ReplayMockDavState::blob_path(&ws_id, forged_rev3_blob.as_str());
        {
            let mut dav_st = h.dav.lock();
            let etag = dav_st.next_etag();
            dav_st.blobs.insert(
                forged_dav_path.clone(),
                StoredDavBlob {
                    bytes: forged_rev3_bytes,
                    etag,
                    last_modified: Utc::now().to_rfc2822(),
                },
            );
            dav_st.gets.clear();
        }

        // Colluding Editor signs a REAL Ed25519 BlobFreshnessCommitment claiming (kv=2, rev=3, prev != 0).
        let non_zero_prev = [0xaau8; 32];
        let editor_forged_comm = h.sign_commitment_with_actor(
            &editor,
            UnsignedBlobFreshnessCommitment {
                workspace_id: ws_id.clone(),
                resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
                key_version: 2,
                revision: 3,
                blob_id: forged_rev3_blob.as_str().to_owned(),
                blob_sha256: forged_rev3_sha,
                prev_blob_sha256: non_zero_prev,
                authority_seq: 2,
                signer_user_id: editor.user_id.clone(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: editor.device_id.clone(),
            },
        );
        let forged_wkek_dto = WkekEpochCommitmentDto {
            format_version: 1,
            signature_algorithm: "ed25519".to_owned(),
            workspace_id: ws_id.clone(),
            wk_version: 2,
            prev_commitment_hash_hex: "00".repeat(32),
            commitment_hash_hex: "11".repeat(32),
            authority_seq: 2,
            authority_statement_hash_hex: "22".repeat(32),
            wrap_posture: "strict_pq_hybrid".to_owned(),
            payload_cipher_suite: "aes-256-gcm".to_owned(),
            recipient_devices_hash_hex: "33".repeat(32),
            wkek_key_commitment_hex: "44".repeat(32),
            issued_at: h.clock.now().timestamp(),
            recorded_at: h.clock.now(),
            signer_user_id: alice.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some(alice.device_id.clone()),
            signature_b64: BASE64_STANDARD.encode([0x55u8; 64]),
            pq_signature_b64: None,
        };
        let forged_wkek_json = serde_json::to_value(&forged_wkek_dto).unwrap();

        // Synchronized MITM: inject single 409 COMMITMENT_CONFLICT on attempt == 0, then serve
        // colluding-server forged (kv=2, rev=3) + forged WkekEpochCommitmentDto on attempt == 1!
        h.counters.reset();
        let conflict_injected = Arc::new(AtomicBool::new(false));
        let conflict_for_int = Arc::clone(&conflict_injected);
        h.set_interceptor(move |method, path| {
            if method == "POST"
                && path.ends_with("/commitment")
                && conflict_for_int
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return Some((
                    StatusCode::CONFLICT,
                    json!({
                        "error": {
                            "code": ERR_COMMITMENT_CONFLICT,
                            "message": "simulated CAS conflict for retry attack"
                        }
                    }),
                ));
            }
            None
        });

        let forged_retry_injected = Arc::new(AtomicUsize::new(0));
        let forged_retry_cb = Arc::clone(&forged_retry_injected);
        let conflict_for_mut = Arc::clone(&conflict_injected);
        let forged_blob_str = forged_rev3_blob.as_str().to_owned();
        let forged_sha_hex = hex::encode(forged_rev3_sha);
        let non_zero_prev_hex = hex::encode(non_zero_prev);
        let editor_uid = editor.user_id.clone();
        let editor_did = editor.device_id.clone();
        let editor_sig_b64 = BASE64_STANDARD.encode(editor_forged_comm.signature.as_bytes());
        h.set_mutator(move |method, path, mut body| {
            if conflict_for_mut.load(Ordering::SeqCst)
                && method == "POST"
                && path == "/v1/keys/envelopes/retrieve"
                && body["resource_id"].as_str() == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
            {
                body["current_blob_id"] = json!(forged_blob_str);
                body["current_blob_sha256_hex"] = json!(forged_sha_hex);
                body["prev_blob_sha256_hex"] = json!(non_zero_prev_hex);
                body["current_revision"] = json!(3u64);
                body["current_key_version"] = json!(2u32);
                body["commitment_authority_seq"] = json!(2u64);
                body["commitment_signer_user_id"] = json!(editor_uid);
                body["commitment_signer_root_generation"] = json!(1u64);
                body["commitment_signer_roster_seq"] = json!(1u64);
                body["commitment_signer_device_id"] = json!(editor_did);
                body["commitment_signature_algorithm"] = json!("ed25519");
                body["commitment_signature_b64"] = json!(editor_sig_b64);
                body["wkek_commitment"] = forged_wkek_json.clone();
                resign_capability_claim_in_retrieve_json(&mut body);
                forged_retry_cb.fetch_add(1, Ordering::SeqCst);
            }
            body
        });

        let attack_err = h
            .encrypt_doc(
                &alice,
                &ws_id,
                "/docs/retry_attack.txt",
                b"retry-attack-payload",
            )
            .await
            .unwrap_err();
        h.clear_interceptor();
        h.clear_mutator();

        assert!(
            attack_err.has_error_code(ERR_COMMITMENT_CONFLICT),
            "retry forged kv=2 bump must fail closed with ERR_COMMITMENT_CONFLICT, got {attack_err:?}"
        );
        assert!(
            conflict_injected.load(Ordering::SeqCst),
            "attempt 0 409 COMMITMENT_CONFLICT must have fired"
        );
        assert_eq!(
            forged_retry_injected.load(Ordering::SeqCst),
            1,
            "attempt 1 forged retrieve response must have been injected exactly once"
        );
        assert_eq!(
            h.counters.post_commitment.load(Ordering::SeqCst),
            1,
            "attempt 1 MUST NOT decrypt, re-seal, or attempt a second POST /commitment"
        );

        let pin_after = alice_ws_store
            .load_optional_v2(&ws_core)
            .unwrap()
            .unwrap()
            .security_pin
            .manifest_commitment_pin()
            .unwrap()
            .clone();
        assert_eq!(
            pin_after, pin_before,
            "Alice's local manifest pin MUST remain at (rev=1, kv=1)"
        );
        let dav_st = h.dav.lock();
        assert!(
            dav_st.blobs.contains_key(&man_v1_path),
            "honest live manifest blob man_v1_blob MUST remain untouched on DAV"
        );
        assert!(
            !dav_st.gets.contains(&forged_dav_path),
            "forged_rev3_blob MUST NEVER have been fetched from DAV during rejected retry"
        );
    }
}

// ============================================================================
// Test 11: Iteration 4 Regression — `veil share` Attempt-0 GET #2 Equivocation
//          (`rev=5'`) & Rollback (`rev=3`) Rejected on Pre-ADR-005 Uncommitted
//          Manifest When Caller Local Pin Starts at `None`
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn t11_iter4_share_attempt0_second_get_equivocation_and_rollback_rejected() {
    let h = M4Harness::start(100).await;
    // Alice starts as pre-ADR-005 legacy user (uncommitted manifest, VEIL_REQUIRE_BLOB_COMMITMENTS=false).
    let alice = h
        .create_actor("alice_t11", "dev_alice_t11", true, false)
        .await;
    let bob = h.create_actor("bob_t11", "dev_bob_t11", false, true).await;

    // 1. Create legacy unsigned workspace -> uncommitted manifest at rev = 1.
    h.advance_totp();
    let create_code = h.totp_code(&alice.totp_secret);
    let mut create_in = ScriptedSecretInput::from_stdin_lines([
        create_code.as_str(),
        alice.dev_passphrase.as_str(),
    ]);
    let ws_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Legacy Share TOCTOU Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json();
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

    // Assign Owner role to Alice and Viewer role to Bob on the server.
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_sess = alice_store.load_for_server(&h.proxy_url).unwrap();
    let alice_dev_id = DeviceId::new(&alice.device_id).unwrap();
    let alice_ks =
        EncryptedDeviceKeystore::load(&alice_store.device_keystore_path(&alice_dev_id)).unwrap();
    let reg = PurgeRegistry::new();
    let mut api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    {
        let kp = reg.register_secret(
            alice_ks
                .unlock(&SecretText::new(&alice.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(alice_dev_id.clone(), kp.clone());
        h.advance_totp();
        let step_code = h.totp_code(&alice.totp_secret);
        let step_resp = api
            .totp_verify(&alice_sess.access_token, &SecretText::new(&step_code))
            .await
            .unwrap();
        let _ = api
            .assign_workspace_role(
                &alice_sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &veil_core::UserId::new(&alice.user_id).unwrap(),
                "owner",
            )
            .await;
        let _ = api
            .assign_workspace_role(
                &alice_sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &veil_core::UserId::new(&bob.user_id).unwrap(),
                "viewer",
            )
            .await;
        kp.purge_now();
    }

    // 2. Encrypt 4 documents in legacy unsigned mode -> uncommitted manifest reaches rev = 5.
    //    Docs 1 and 2 are `--restricted` so `veil share` runs cleanly for two independent runs.
    let mut restricted_doc_ids = Vec::new();
    let mut genuine_rev3_bytes: Option<Vec<u8>> = None;
    for idx in 1..=4usize {
        let in_path = h.work_dir.path().join(format!("t11_legacy_{idx}.bin"));
        fs::write(&in_path, format!("legacy-t11-body-{idx}")).unwrap();
        let vpath = format!("/legacy_t11_{idx}.txt");
        h.advance_totp();
        let enc_totp = h.totp_code(&alice.totp_secret);
        let mut enc_in = ScriptedSecretInput::from_stdin_lines([
            alice.dev_passphrase.as_str(),
            enc_totp.as_str(),
        ]);
        let mut args = vec![
            "--json",
            "encrypt",
            "--workspace-id",
            ws_id.as_str(),
            "--input",
            in_path.to_str().unwrap(),
            "--virtual-path",
            vpath.as_str(),
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if idx <= 2 {
            args.push("--restricted");
        }
        let enc = h
            .run_cli(&alice.config_dir, &args, &mut enc_in)
            .await
            .unwrap()
            .json();
        assert_eq!(enc["manifest_revision"], u64::try_from(idx + 1).unwrap());
        if idx <= 2 {
            restricted_doc_ids.push(enc["resource_id"].as_str().unwrap().to_owned());
        }
        if idx == 2 {
            // Manifest is at rev = 3; capture genuine rev = 3 ciphertext from DAV!
            let rec_rev3 = h
                .state
                .key_vault
                .find_opaque_resource(&ws_core, &man_res)
                .await
                .unwrap()
                .unwrap();
            let rev3_path =
                ReplayMockDavState::blob_path(&ws_id, rec_rev3.current_blob_id.as_str());
            genuine_rev3_bytes = Some(h.dav.lock().blobs[&rev3_path].bytes.clone());
        }
    }
    let genuine_rev3_bytes = genuine_rev3_bytes.unwrap();
    let doc1_res_id = restricted_doc_ids[0].clone();
    let doc2_res_id = restricted_doc_ids[1].clone();

    // Verify server row is STILL pre-ADR-005 uncommitted (`current_blob_sha256 IS NULL`) at rev = 5.
    let raw_rec_rev5 = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert!(
        raw_rec_rev5.current_blob_sha256.is_none(),
        "manifest must still be pre-ADR-005 uncommitted before test runs"
    );
    let man_rev5_blob = raw_rec_rev5.current_blob_id.clone();
    let man_rev5_path = ReplayMockDavState::blob_path(&ws_id, man_rev5_blob.as_str());
    let genuine_rev5_bytes = h.dav.lock().blobs[&man_rev5_path].bytes.clone();
    let sha_5: [u8; 32] = Sha256::digest(&genuine_rev5_bytes).into();
    let sha_5_hex = hex::encode(sha_5);

    // 3. Construct genuine equivocating `rev = 5'` manifest ciphertext under real WKEK v1
    //    (same revision = 5, different ciphertext SHA-256).
    let equivocating_rev5_alt_bytes = {
        let kp3 = reg.register_secret(
            alice_ks
                .unlock(&SecretText::new(&alice.dev_passphrase), &reg)
                .unwrap(),
        );
        let mut sess_for_open = alice_store.load_for_server(&h.proxy_url).unwrap();
        api.set_dpop_signer(alice_dev_id.clone(), kp3.clone());
        h.advance_totp();
        let open_code = h.totp_code(&alice.totp_secret);
        let open_step = api
            .totp_verify(&sess_for_open.access_token, &SecretText::new(&open_code))
            .await
            .unwrap();
        sess_for_open.step_up_token = Some(open_step.step_up_token);

        let ret = ephemeral_retrieve_verified(
            &api,
            &alice_store,
            &sess_for_open,
            None,
            &ws_core,
            &man_res,
            &alice_dev_id,
            None,
            h.clock.now(),
        )
        .await
        .unwrap();
        assert!(
            ret.current_blob_sha256_hex.is_none() && ret.current_revision.is_none(),
            "server MUST emit (None, None) for uncommitted pre-ADR-005 manifest"
        );
        let unlocked = verify_and_unlock_workspace_epoch(
            &api,
            &alice_store,
            &sess_for_open,
            &ws_core,
            &alice_dev_id,
            ret,
            &kp3,
            &reg,
            None,
            EpochVerificationMode::ReadOnlyUnwrap,
            false,
            false,
            h.clock.now(),
            MemoryLockPolicy::NoLock,
        )
        .await
        .unwrap();
        let crypto_ws_id = ws_core.to_crypto_id().unwrap();
        let enc_rev5 = EncryptedWorkspaceManifest::from_bytes(&genuine_rev5_bytes).unwrap();
        let mut alt_manifest = unlocked
            .wkek_key_handle
            .with_lock(|key| enc_rev5.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT))
            .unwrap();
        assert_eq!(alt_manifest.revision, 5);
        alt_manifest.display_name = "Equivocated Fork Vault rev5'".to_owned();
        let alt_wire = unlocked
            .wkek_key_handle
            .with_lock(|key| {
                EncryptedWorkspaceManifest::seal(
                    &crypto_ws_id,
                    &alt_manifest,
                    unlocked.manifest_cipher,
                    key,
                    WORKSPACE_MANIFEST_AAD_CONTEXT,
                )
                .unwrap()
                .to_bytes()
            })
            .unwrap();
        unlocked.wkek_key_handle.purge_now();
        unlocked.wkek_buf_handle.purge_now();
        kp3.purge_now();
        alt_wire
    };
    let sha_5_alt: [u8; 32] = Sha256::digest(&equivocating_rev5_alt_bytes).into();
    assert_ne!(
        sha_5_alt, sha_5,
        "equivocating rev 5' ciphertext MUST have a distinct SHA-256 digest"
    );

    let alice_ws_store = WorkspaceStateStore::from_session_store(&alice_store);
    let alice_ws_state_path = alice_ws_store.state_path(&ws_core);

    // 5. Run 1 — Equivocating `rev = 5'` served on GET #2 (`attempt == 0`) with caller local pin = None:
    //    MUST fail closed with ERR_MANIFEST_ROLLBACK_DETECTED, post_commitment == 0,
    //    server stays uncommitted, and local pin stays at genuine (rev=5, sha_5)!
    if alice_ws_state_path.exists() {
        fs::remove_file(&alice_ws_state_path).unwrap();
    }
    assert!(
        alice_ws_store.load_optional_v2(&ws_core).unwrap().is_none(),
        "caller local pin must start at None before Run 1"
    );
    h.counters.reset();
    h.dav.lock().sequenced_get_overrides.insert(
        man_rev5_path.clone(),
        VecDeque::from([genuine_rev5_bytes.clone(), equivocating_rev5_alt_bytes]),
    );
    h.advance_totp();
    let sh1_totp = h.totp_code(&alice.totp_secret);
    let mut sh1_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), sh1_totp.as_str()]);
    let err_equiv = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &doc1_res_id,
                "--recipient-user",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut sh1_in,
        )
        .await
        .unwrap_err();
    assert!(
        err_equiv.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "attempt 0 GET #2 equivocating rev=5' MUST fail closed with ERR_MANIFEST_ROLLBACK_DETECTED, got {err_equiv:?}"
    );
    assert_eq!(
        h.counters.post_commitment.load(Ordering::SeqCst),
        0,
        "server MUST NEVER receive POST /commitment on equivocating attempt 0 GET #2"
    );
    assert!(
        h.dav.lock().sequenced_get_overrides[&man_rev5_path].is_empty(),
        "both GET #1 (rev=5) and GET #2 (rev=5') MUST have been served by ReplayMockDavServer"
    );
    let srv_after_run1 = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert!(
        srv_after_run1.current_blob_sha256.is_none(),
        "server manifest row MUST remain uncommitted after rejected equivocation"
    );
    assert_eq!(srv_after_run1.current_blob_id, man_rev5_blob);
    let pin_after_run1 = alice_ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin
        .manifest_commitment_pin()
        .unwrap()
        .clone();
    assert_eq!(pin_after_run1.highest_revision, 5);
    assert_eq!(pin_after_run1.last_blob_sha256_hex, sha_5_hex);

    // 6. Run 2 — Rolled-back `rev = 3` served on GET #2 (`attempt == 0`) with caller local pin = None:
    //    MUST fail closed with ERR_MANIFEST_ROLLBACK_DETECTED, post_commitment == 0,
    //    server stays uncommitted, and local pin stays at genuine (rev=5, sha_5)!
    if alice_ws_state_path.exists() {
        fs::remove_file(&alice_ws_state_path).unwrap();
    }
    assert!(
        alice_ws_store.load_optional_v2(&ws_core).unwrap().is_none(),
        "caller local pin must start at None before Run 2"
    );
    h.counters.reset();
    h.dav.lock().sequenced_get_overrides.insert(
        man_rev5_path.clone(),
        VecDeque::from([genuine_rev5_bytes, genuine_rev3_bytes]),
    );
    h.advance_totp();
    let sh2_totp = h.totp_code(&alice.totp_secret);
    let mut sh2_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), sh2_totp.as_str()]);
    let err_rollback = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &doc2_res_id,
                "--recipient-user",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut sh2_in,
        )
        .await
        .unwrap_err();
    assert!(
        err_rollback.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "attempt 0 GET #2 rolled-back rev=3 MUST fail closed with ERR_MANIFEST_ROLLBACK_DETECTED, got {err_rollback:?}"
    );
    assert_eq!(
        h.counters.post_commitment.load(Ordering::SeqCst),
        0,
        "server MUST NEVER receive POST /commitment on rolled-back attempt 0 GET #2"
    );
    assert!(
        h.dav.lock().sequenced_get_overrides[&man_rev5_path].is_empty(),
        "both GET #1 (rev=5) and GET #2 (rev=3) MUST have been served by ReplayMockDavServer"
    );
    let srv_after_run2 = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert!(
        srv_after_run2.current_blob_sha256.is_none(),
        "server manifest row MUST remain uncommitted after rejected rollback"
    );
    assert_eq!(srv_after_run2.current_blob_id, man_rev5_blob);
    let pin_after_run2 = alice_ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin
        .manifest_commitment_pin()
        .unwrap()
        .clone();
    assert_eq!(pin_after_run2.highest_revision, 5);
    assert_eq!(pin_after_run2.last_blob_sha256_hex, sha_5_hex);
}

// ============================================================================
// Test 12: Iteration 5 Regression — `veil share` Retry Attempt 1 Persists
//          Verified Monotonic Pins & Blocks Attempt 2 Rollback (`rev 3 -> rev 2`)
//          on a Signed Committed Workspace (`VEIL_REQUIRE_BLOB_COMMITMENTS=true`)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn t12_iter5_share_attempt1_persists_pins_and_blocks_attempt2_rollback_on_committed_ws() {
    let h = M4Harness::start_with_require_commitments(100, true).await;
    let alice = h
        .create_actor("alice_t12", "dev_alice_t12", true, true)
        .await;
    let bob = h.create_actor("bob_t12", "dev_bob_t12", false, true).await;
    let charlie = h
        .create_actor("charlie_t12", "dev_charlie_t12", false, true)
        .await;

    // 1. Create signed committed workspace (rev = 1) and add Bob (Editor) + Charlie (Viewer).
    let ws_json = h
        .create_workspace(&alice, "Signed Share Retry Pin Vault")
        .await;
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    h.add_member(&alice, &ws_id, &bob, "editor").await;
    h.add_member(&alice, &ws_id, &charlie, "viewer").await;

    // 2. Alice encrypts a `--restricted` document -> committed manifest advances to rev = 2.
    let in_path = h.work_dir.path().join("t12_restricted.bin");
    fs::write(&in_path, b"t12-restricted-secret-payload").unwrap();
    h.advance_totp();
    let enc_totp = h.totp_code(&alice.totp_secret);
    let mut enc_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), enc_totp.as_str()]);
    let enc_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                ws_id.as_str(),
                "--input",
                in_path.to_str().unwrap(),
                "--virtual-path",
                "/docs/t12_restricted.txt",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(enc_json["manifest_revision"], 2);
    let restricted_doc_id = enc_json["resource_id"].as_str().unwrap().to_owned();

    // Capture genuine signed `rev = 2` retrieve JSON and DAV ciphertext.
    let captured_rev2_retrieve: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let capture_slot = Arc::clone(&captured_rev2_retrieve);
    h.set_mutator(move |method, path, body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            *capture_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(body.clone());
        }
        body
    });
    let list_rev2 = h.list_ws(&alice, &ws_id).await.unwrap().json();
    h.clear_mutator();
    assert_eq!(list_rev2["manifest_revision"], 2);

    let rev2_retrieve_json = captured_rev2_retrieve
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .expect("captured genuine rev=2 manifest retrieve response");
    assert_eq!(rev2_retrieve_json["current_revision"].as_u64(), Some(2));
    let man_rev2_blob = rev2_retrieve_json["current_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let man_rev2_path = ReplayMockDavState::blob_path(&ws_id, &man_rev2_blob);
    let man_rev2_bytes = h.dav.lock().blobs[&man_rev2_path].bytes.clone();
    let sha_2: [u8; 32] = Sha256::digest(&man_rev2_bytes).into();
    let sha_2_hex = hex::encode(sha_2);
    assert_eq!(
        rev2_retrieve_json["current_blob_sha256_hex"].as_str(),
        Some(sha_2_hex.as_str())
    );

    let alice_ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let pin_at_rev2 = alice_ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin
        .manifest_commitment_pin()
        .unwrap()
        .clone();
    assert_eq!(pin_at_rev2.highest_revision, 2);
    assert_eq!(pin_at_rev2.last_blob_sha256_hex, sha_2_hex);

    // 3. Bob (Editor) legitimately encrypts a doc -> server advances manifest to committed rev = 3
    //    (`man_rev3_blob`, `sha_3`, `prev = sha_2`, signed by Bob).
    let bob_enc = h
        .encrypt_doc(&bob, &ws_id, "/docs/t12_bob.txt", b"bob-t12-payload")
        .await
        .unwrap()
        .json();
    assert_eq!(bob_enc["manifest_revision"], 3);

    let srv_rev3 = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv_rev3.current_revision, 3);
    let man_rev3_blob = srv_rev3.current_blob_id.clone();
    let man_rev3_path = ReplayMockDavState::blob_path(&ws_id, man_rev3_blob.as_str());
    let man_rev3_bytes = h.dav.lock().blobs[&man_rev3_path].bytes.clone();
    let sha_3: [u8; 32] = Sha256::digest(&man_rev3_bytes).into();
    let sha_3_hex = hex::encode(sha_3);
    assert_eq!(srv_rev3.current_blob_sha256, Some(sha_3));
    assert_eq!(srv_rev3.prev_blob_sha256, Some(sha_2));

    // Simulate adversarial blind storage retaining the superseded `man_rev2_blob` ciphertext
    // so the compromised server can replay `rev = 2` on attempt == 0 and attempt == 2.
    {
        let mut dav_st = h.dav.lock();
        let etag = dav_st.next_etag();
        dav_st.blobs.insert(
            man_rev2_path.clone(),
            StoredDavBlob {
                bytes: man_rev2_bytes,
                etag,
                last_modified: Utc::now().to_rfc2822(),
            },
        );
    }

    // 4. Synchronized MITM during Alice's `veil share` for Charlie:
    //    - Manifest retrieve #1 (Phase 1 & attempt == 0): replay genuine signed `rev = 2` ->
    //      inject 409 COMMITMENT_CONFLICT on POST /commitment #1.
    //    - Manifest retrieve #2 (attempt == 1): pass through real server's genuine committed
    //      `rev = 3` (`sha_3`) so Alice MUST persist `(rev = 3, sha_3)` to disk ->
    //      inject 409 COMMITMENT_CONFLICT on POST /commitment #2.
    //    - Manifest retrieve #3 (attempt == 2): replay genuine signed `rev = 2` (`sha_2`) ->
    //      MUST FAIL CLOSED with ERR_MANIFEST_ROLLBACK_DETECTED (NO 3rd POST /commitment!).
    h.counters.reset();
    let commit_conflicts_injected = Arc::new(AtomicUsize::new(0));
    let conflicts_for_int = Arc::clone(&commit_conflicts_injected);
    h.set_interceptor(move |method, path| {
        if method == "POST" && path.ends_with("/commitment") {
            let n = conflicts_for_int.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                return Some((
                    StatusCode::CONFLICT,
                    json!({
                        "error": {
                            "code": ERR_COMMITMENT_CONFLICT,
                            "message": format!("simulated CAS conflict #{}", n + 1)
                        }
                    }),
                ));
            }
        }
        None
    });

    let manifest_retrieves_seen = Arc::new(AtomicUsize::new(0));
    let retrieves_for_mut = Arc::clone(&manifest_retrieves_seen);
    let rev2_template = rev2_retrieve_json.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            let call_idx = retrieves_for_mut.fetch_add(1, Ordering::SeqCst);
            if call_idx == 0 || call_idx == 2 {
                for field in [
                    "current_blob_id",
                    "current_blob_sha256_hex",
                    "prev_blob_sha256_hex",
                    "current_revision",
                    "current_key_version",
                    "commitment_signature_algorithm",
                    "commitment_authority_seq",
                    "commitment_signer_user_id",
                    "commitment_signer_root_generation",
                    "commitment_signer_roster_seq",
                    "commitment_signer_device_id",
                    "commitment_signature_b64",
                    "commitment_pq_signature_b64",
                ] {
                    if let Some(v) = rev2_template.get(field) {
                        body[field] = v.clone();
                    } else if let Some(obj) = body.as_object_mut() {
                        obj.remove(field);
                    }
                }
                resign_capability_claim_in_retrieve_json(&mut body);
            }
        }
        body
    });

    h.advance_totp();
    let share_totp = h.totp_code(&alice.totp_secret);
    let mut share_in =
        ScriptedSecretInput::from_stdin_lines([alice.dev_passphrase.as_str(), share_totp.as_str()]);
    let share_err = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &restricted_doc_id,
                "--recipient-user",
                &charlie.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await
        .unwrap_err();
    h.clear_interceptor();
    h.clear_mutator();

    // 5. Strict assertions:
    //    (1) Fails closed with ERR_MANIFEST_ROLLBACK_DETECTED on attempt == 2 rollback (2 < 3).
    assert!(
        share_err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "attempt 2 replayed rev=2 after attempt 1 verified rev=3 MUST fail closed with ERR_MANIFEST_ROLLBACK_DETECTED, got {share_err:?}"
    );
    //    (2) Exactly 2 POST /commitment calls (attempt 0 + attempt 1); NO 3rd forked commit!
    assert_eq!(
        h.counters.post_commitment.load(Ordering::SeqCst),
        2,
        "server MUST NOT receive a 3rd POST /commitment for a forked rev=3'"
    );
    assert_eq!(
        manifest_retrieves_seen.load(Ordering::SeqCst),
        3,
        "all 3 manifest retrieves (Phase 1 rev=2, attempt 1 genuine rev=3, attempt 2 replayed rev=2) MUST have executed"
    );
    //    (3) Alice's local WorkspaceStateStore v2 manifest pin monotonically advanced to (rev=3, sha_3).
    let pin_after = alice_ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin
        .manifest_commitment_pin()
        .unwrap()
        .clone();
    assert_eq!(
        pin_after.highest_revision, 3,
        "Alice's local manifest pin MUST be monotonically persisted at rev=3 from attempt 1"
    );
    assert_eq!(
        pin_after.last_blob_sha256_hex, sha_3_hex,
        "Alice's local manifest pin MUST store sha_3 from attempt 1"
    );
    assert_eq!(
        pin_after.last_commitment_authority_seq,
        Some(3),
        "Alice's local manifest pin MUST retain Bob's committed authority_seq=3"
    );
    //    (4) Server's live manifest row remains untouched at (rev=3, man_rev3_blob, sha_3).
    let srv_after = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv_after.current_revision, 3);
    assert_eq!(srv_after.current_blob_id, man_rev3_blob);
    assert_eq!(srv_after.current_blob_sha256, Some(sha_3));
}
