//! ADR-005 Story 4 (GitHub Issue #185) — Opaque-Box CLI E2E Test Suite (`S4`).
//!
//! Strictly implements `TEST_INFRA.md` Suite `S4` covering:
//! - Tier 1: `T1-F06-04`, `T1-F11-05`, `T1-F12-01..04`, `T1-F13-01..05`,
//!   `T1-F14-01`, `T1-F14-02`, `T1-F14-05`, `T1-F18-01..05`
//! - Tier 2: `T2-F06-05`, `T2-F11-01..03`, `T2-F11-05`, `T2-F12-01..05`,
//!   `T2-F13-01..06`, `T2-F14-05`, `T2-F18-01..06`
//! - Tier 3: `T3-01`, `T3-02`, `T3-03`, `T3-04`, `T3-05`, `T3-06`, `T3-10`
//! - Tier 4: `T4-01`, `T4-04`
//!
//! Runs against a real in-process `veil-server` (`InMemoryIdentityStore::new_linked_triple`),
//! programmable Axum `MitmProxy` (with real server capability signing key for colluding-server
//! attacks), and `ReplayMockDavServer` (recording every `WebDAV` `If-Match` / `If-None-Match`
//! header and injecting stale/forked/tampered ciphertexts).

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
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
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
    AUDIT_CHECKPOINT_PIN_FILENAME, AuditCheckpointDto, AuditCheckpointPinFile,
    BlobFreshnessCommitmentInputDto, CapabilityClaimsDto, Cli, CliClock, CliError,
    CommitResourceBlobRequestDto, ERR_AUDIT_ROLLBACK_DETECTED, ERR_BLOB_COMMITMENT_REQUIRED,
    ERR_BLOB_ROLLBACK_DETECTED, ERR_COMMITMENT_CONFLICT, ERR_MANIFEST_ROLLBACK_DETECTED,
    EncryptedAccountRootKeystore, EncryptedDeviceKeystore, EpochVerificationMode,
    ExpectedCapabilityContext, LocalWorkspaceState, LocalWorkspaceStateV2, ResourceCommitmentPinV2,
    ScriptedSecretInput, SecretText, SessionStore, SignedCapabilityClaimDto, VeilApiClient,
    WORKSPACE_MANIFEST_RESOURCE_ID, WORKSPACE_STATE_VERSION_V1, WORKSPACE_STATE_VERSION_V2,
    WorkspaceAuthorityStatementInputDto, WorkspaceSecurityPinV2, WorkspaceStateStore,
    WorkspaceWrappedDekInputDto, audit_checkpoint_dto_to_signed, ephemeral_retrieve_verified,
    fetch_and_verify_workspace_authority, persist_resource_commitment_pin,
    run_cli_with_io_clock_and_env, sha256_hex_lowercase, verify_and_unlock_workspace_epoch,
    verify_fetched_blob_commitment, verify_fetched_blob_commitment_sync,
    verify_opened_manifest_commitment, verify_opened_manifest_commitment_sync,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    Ed25519SigningKey, KdfParams, MemoryLockPolicy, OpaqueBlobName, PurgeRegistry, SecretBuffer,
    SignedAuditCheckpoint, SignedBlobFreshnessCommitment, UnsignedAuditCheckpoint,
    UnsignedBlobFreshnessCommitment, UnsignedWorkspaceAuthorityStatement, WorkspaceAuthorityMember,
    WorkspaceAuthorityRole, sign_audit_checkpoint, sign_workspace_authority_statement,
};
use veil_server::{
    AppState, Argon2Config, AuditStore, BOOTSTRAP_TOKEN_HEADER, Clock, DpopNonceStore,
    ExchangeSessionManager, ExchangeSessionStore, IdentityStore, InMemoryAuditStore,
    InMemoryDpopNonceStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    KeyVaultStore, PolicyStore, ServerConfig, build_router,
};

const BOOTSTRAP_SECRET: &str = "s4_story185_cli_e2e_bootstrap_secret_98765";
const CAP_SIGNING_SEED: [u8; 32] = [0x6d; 32];
const AUDIT_SIGNING_SEED: [u8; 32] = [0x7e; 32];
const WEBDAV_USER: &str = "veil-s4-dav";
const WEBDAV_PASSWORD: &str = "s4-webdav-app-password-5432";
const MAX_WORKSPACE_STATE_FILE_BYTES: usize = 4 * 1024 * 1024;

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
// ReplayMockDavServer (records every PUT If-Match / If-None-Match + replay)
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
        format!("s4-dav-etag-{}", self.etag_counter)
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
}

impl ProxyCounters {
    fn new() -> Self {
        Self {
            post_commitment: AtomicUsize::new(0),
            get_audit_checkpoint: AtomicUsize::new(0),
            get_historical_signers: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.post_commitment.store(0, Ordering::SeqCst);
        self.get_audit_checkpoint.store(0, Ordering::SeqCst);
        self.get_historical_signers.store(0, Ordering::SeqCst);
    }
}

struct ProxyState {
    upstream: Mutex<String>,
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

    let upstream_base = st
        .upstream
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let upstream_url = format!("{upstream_base}{path_and_query}");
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

fn apply_signed_commitment_to_retrieve_json(
    body: &mut Value,
    signed: &SignedBlobFreshnessCommitment,
) {
    let dto = BlobFreshnessCommitmentInputDto::from_signed(signed, None);
    body["current_blob_id"] = json!(signed.blob_id);
    body["current_key_version"] = json!(signed.key_version);
    body["current_revision"] = json!(signed.revision);
    body["current_blob_sha256_hex"] = json!(dto.blob_ciphertext_sha256_hex);
    body["prev_blob_sha256_hex"] = json!(hex::encode(signed.prev_blob_sha256));
    body["commitment_signature_algorithm"] = json!(dto.commitment_signature_algorithm);
    body["commitment_authority_seq"] = json!(dto.commitment_authority_seq);
    body["commitment_signer_user_id"] = json!(signed.signer_user_id);
    body["commitment_signer_root_generation"] = json!(dto.commitment_signer_root_generation);
    body["commitment_signer_roster_seq"] = json!(dto.commitment_signer_roster_seq);
    body["commitment_signer_device_id"] = json!(signed.signer_device_id);
    body["commitment_signature_b64"] = json!(dto.commitment_signature_b64);
    body["commitment_pq_signature_b64"] = json!(dto.commitment_pq_signature_b64);
    resign_capability_claim_in_retrieve_json(body);
}

// ---------------------------------------------------------------------------
// Unified S4 CLI E2E Harness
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

struct S4Harness {
    server_url: String,
    proxy_url: String,
    clock: Arc<TestClock>,
    http: Client,
    dav: ReplayMockDavServer,
    proxy: Arc<ProxyState>,
    counters: Arc<ProxyCounters>,
    identity: Arc<InMemoryIdentityStore>,
    policy: Arc<InMemoryPolicyStore>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    audit: Arc<InMemoryAuditStore>,
    exchange: Arc<ExchangeSessionManager>,
    dpop: Arc<InMemoryDpopNonceStore>,
    state: AppState,
    work_dir: TempDir,
    server_handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    proxy_handle: tokio::task::JoinHandle<()>,
}

impl Drop for S4Harness {
    fn drop(&mut self) {
        self.proxy_handle.abort();
        for handle in self
            .server_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            handle.abort();
        }
    }
}

impl S4Harness {
    async fn start(audit_interval_events: u64) -> Self {
        Self::start_with_require_commitments(audit_interval_events, false).await
    }

    fn build_server_config(
        audit_interval_events: u64,
        require_blob_commitments: bool,
    ) -> ServerConfig {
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
                "story185-s4-audit-ckpt-v1".to_owned(),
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
        cfg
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

        let cfg = Self::build_server_config(audit_interval_events, require_blob_commitments);
        let state = AppState::with_all_stores_and_dpop(
            Arc::new(cfg),
            Arc::clone(&identity) as Arc<dyn IdentityStore>,
            Arc::clone(&policy) as Arc<dyn PolicyStore>,
            Arc::clone(&key_vault) as Arc<dyn KeyVaultStore>,
            Arc::clone(&audit) as Arc<dyn AuditStore>,
            Arc::clone(&exchange) as Arc<dyn ExchangeSessionStore>,
            Arc::clone(&dpop) as Arc<dyn DpopNonceStore>,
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
            upstream: Mutex::new(server_url.clone()),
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
            identity,
            policy,
            key_vault,
            audit,
            exchange,
            dpop,
            state,
            work_dir: tempfile::tempdir().unwrap(),
            server_handles: Mutex::new(vec![server_handle]),
            proxy_handle,
        }
    }

    /// Simulates a zero-downtime server rolling restart flipping `VEIL_REQUIRE_BLOB_COMMITMENTS`
    /// while preserving all live in-memory Identity, Policy, `KeyVault`, Audit, and `DPoP` state.
    async fn hot_swap_require_blob_commitments(
        &self,
        audit_interval_events: u64,
        require_blob_commitments: bool,
    ) -> String {
        let cfg = Self::build_server_config(audit_interval_events, require_blob_commitments);
        let new_state = AppState::with_all_stores_and_dpop(
            Arc::new(cfg),
            Arc::clone(&self.identity) as Arc<dyn IdentityStore>,
            Arc::clone(&self.policy) as Arc<dyn PolicyStore>,
            Arc::clone(&self.key_vault) as Arc<dyn KeyVaultStore>,
            Arc::clone(&self.audit) as Arc<dyn AuditStore>,
            Arc::clone(&self.exchange) as Arc<dyn ExchangeSessionStore>,
            Arc::clone(&self.dpop) as Arc<dyn DpopNonceStore>,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
        )
        .unwrap();
        let srv_router = build_router(new_state);
        let srv_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let new_url = format!("http://{srv_addr}");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                srv_listener,
                srv_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        self.server_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(handle);
        self.proxy
            .upstream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone_from(&new_url);
        new_url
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
            "s4@veil.test".to_owned(),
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

        let mut login_in = ScriptedSecretInput::from_stdin_lines([account_pw.as_str()]);
        let _ = self
            .run_cli_no_storage(
                &config_dir,
                &["--json", "login", "--username", name, "--password-stdin"],
                &mut login_in,
            )
            .await
            .unwrap();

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
        self.encrypt_doc_opt(actor, ws_id, vpath, plaintext, false)
            .await
    }

    async fn encrypt_doc_opt(
        &self,
        actor: &Actor,
        ws_id: &str,
        vpath: &str,
        plaintext: &[u8],
        restricted: bool,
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
        let mut args = vec![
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
        ];
        if restricted {
            args.push("--restricted");
        }
        self.run_cli(&actor.config_dir, &args, &mut inp).await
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

    async fn share_doc(
        &self,
        actor: &Actor,
        ws_id: &str,
        res_id: &str,
        recipient_uid: &str,
    ) -> Result<CliRunResult, CliError> {
        self.advance_totp();
        let code = self.totp_code(&actor.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([actor.dev_passphrase.as_str(), code.as_str()]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                ws_id,
                "--resource-id",
                res_id,
                "--recipient-user",
                recipient_uid,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut inp,
        )
        .await
    }

    async fn rotate_wkek(
        &self,
        actor: &Actor,
        ws_id: &str,
        remove_member: Option<&str>,
    ) -> Result<CliRunResult, CliError> {
        self.advance_totp();
        let code = self.totp_code(&actor.totp_secret);
        let mut lines = vec![actor.dev_passphrase.as_str(), code.as_str()];
        let mut args = vec![
            "--json",
            "workspace",
            "rotate-wkek",
            "--workspace-id",
            ws_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if let Some(uid) = remove_member {
            args.push("--remove-member");
            args.push(uid);
            args.push("--root-passphrase-stdin");
            lines.push(actor.root_passphrase.as_str());
        }
        let mut inp = ScriptedSecretInput::from_stdin_lines(lines);
        self.run_cli(&actor.config_dir, &args, &mut inp).await
    }

    async fn rotate_all(&self, actor: &Actor, ws_id: &str) -> Result<CliRunResult, CliError> {
        self.advance_totp();
        let code = self.totp_code(&actor.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([actor.dev_passphrase.as_str(), code.as_str()]);
        self.run_cli(
            &actor.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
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
    ) -> SignedBlobFreshnessCommitment {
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

    async fn authed_api_for(
        &self,
        actor: &Actor,
    ) -> (
        VeilApiClient,
        SessionStore,
        veil_cli::LocalSession,
        PurgeRegistry,
    ) {
        let store = SessionStore::new(actor.config_dir.clone());
        let mut sess = store.load_for_server(&self.proxy_url).unwrap();
        let dev_id = DeviceId::new(&actor.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        let mut api = VeilApiClient::new(&self.proxy_url)
            .unwrap()
            .with_clock(self.cli_clock());
        api.set_dpop_signer(dev_id, kp);
        self.advance_totp();
        let step_code = self.totp_code(&actor.totp_secret);
        let step = api
            .totp_verify(&sess.access_token, &SecretText::new(&step_code))
            .await
            .unwrap();
        sess.step_up_token = Some(step.step_up_token);
        (api, store, sess, reg)
    }
}

// ============================================================================
// F6 — CapabilityClaimsDto Canonical Signing Bytes (T1-F06-04 & T2-F06-05)
// ============================================================================

#[tokio::test]
async fn t1_f06_04_and_t2_f06_05_capability_claims_dto_canonical_bytes_committed_legacy_and_pre_story4()
 {
    let h = S4Harness::start(100).await;

    // 1. Committed resource (signed workspace -> current_blob_sha256_hex = Some, current_revision = Some(1))
    let alice = h
        .create_actor("alice_f06", "dev_alice_f06", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "F06 Committed WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let enc = h
        .encrypt_doc(&alice, &ws_id, "/f06.txt", b"f06-committed-body")
        .await
        .unwrap()
        .json();
    let res_id = ResourceId::new(enc["resource_id"].as_str().unwrap()).unwrap();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let dev_id = DeviceId::new(&alice.device_id).unwrap();

    let (api, store, sess, _reg) = h.authed_api_for(&alice).await;
    let cap_key = api.capability_public_key().await.unwrap();
    let committed_resp = ephemeral_retrieve_verified(
        &api,
        &store,
        &sess,
        None,
        &ws_core,
        &res_id,
        &dev_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    assert!(committed_resp.current_blob_sha256_hex.is_some());
    assert_eq!(committed_resp.current_revision, Some(1));
    assert_eq!(
        committed_resp
            .capability_claim
            .claims
            .current_blob_sha256_hex,
        committed_resp.current_blob_sha256_hex
    );
    assert_eq!(
        committed_resp.capability_claim.claims.current_revision,
        Some(1)
    );

    // Verify canonical_signing_bytes() verifies byte-for-byte with verify_strict
    let signing_bytes = committed_resp
        .capability_claim
        .claims
        .canonical_signing_bytes()
        .unwrap();
    assert_ne!(signing_bytes, [] as [u8; 0]);
    committed_resp
        .capability_claim
        .verify_strict(
            &cap_key,
            &ExpectedCapabilityContext {
                user_id: &alice.user_id,
                device_id: &alice.device_id,
                workspace_id: &ws_id,
                resource_id: res_id.as_str(),
                key_version: committed_resp.current_key_version,
                retrieval_nonce: committed_resp
                    .capability_claim
                    .claims
                    .retrieval_nonce
                    .as_deref()
                    .unwrap(),
            },
            h.clock.now(),
        )
        .unwrap();

    // 2. Legacy uncommitted resource (None / None emission invariant)
    let legacy = h
        .create_actor("legacy_f06", "dev_legacy_f06", false, false)
        .await;
    h.advance_totp();
    let c = h.totp_code(&legacy.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([c.as_str(), legacy.dev_passphrase.as_str()]);
    let leg_ws = h
        .run_cli(
            &legacy.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "F06 Legacy WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json();
    let leg_ws_id = WorkspaceId::new(leg_ws["workspace_id"].as_str().unwrap()).unwrap();
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let leg_dev = DeviceId::new(&legacy.device_id).unwrap();
    api.assign_workspace_role(
        &sess.access_token,
        sess.step_up_token.as_ref(),
        &leg_ws_id,
        &UserId::new(&legacy.user_id).unwrap(),
        "owner",
    )
    .await
    .unwrap();
    let _ = h
        .encrypt_doc(
            &legacy,
            leg_ws_id.as_str(),
            "/legacy_f06.txt",
            b"legacy-f06",
        )
        .await
        .unwrap();

    let (leg_api, leg_store, leg_sess, _leg_reg) = h.authed_api_for(&legacy).await;
    let leg_resp = ephemeral_retrieve_verified(
        &leg_api,
        &leg_store,
        &leg_sess,
        None,
        &leg_ws_id,
        &man_res,
        &leg_dev,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    assert!(leg_resp.current_blob_sha256_hex.is_none());
    assert!(leg_resp.current_revision.is_none());
    assert!(
        leg_resp
            .capability_claim
            .claims
            .current_blob_sha256_hex
            .is_none()
    );
    assert!(leg_resp.capability_claim.claims.current_revision.is_none());
    assert!(leg_resp.capability_claim.claims.current_blob_id.is_some());
    leg_resp
        .capability_claim
        .verify_strict(
            &cap_key,
            &ExpectedCapabilityContext {
                user_id: &legacy.user_id,
                device_id: &legacy.device_id,
                workspace_id: leg_ws_id.as_str(),
                resource_id: WORKSPACE_MANIFEST_RESOURCE_ID,
                key_version: leg_resp.current_key_version,
                retrieval_nonce: leg_resp
                    .capability_claim
                    .claims
                    .retrieval_nonce
                    .as_deref()
                    .unwrap(),
            },
            h.clock.now(),
        )
        .unwrap();

    // 3. T2-F06-05: Pre-Story-4 CapabilityClaims JSON (missing all 3 new fields) deserializes cleanly via serde(default)
    let mut legacy_json = serde_json::to_value(&leg_resp.capability_claim.claims).unwrap();
    let obj = legacy_json.as_object_mut().unwrap();
    obj.remove("current_blob_id");
    obj.remove("current_blob_sha256_hex");
    obj.remove("current_revision");
    let decoded: CapabilityClaimsDto = serde_json::from_value(legacy_json).unwrap();
    assert!(decoded.current_blob_id.is_none());
    assert!(decoded.current_blob_sha256_hex.is_none());
    assert!(decoded.current_revision.is_none());
    assert_ne!(decoded.canonical_signing_bytes().unwrap(), [] as [u8; 0]);
}

// ============================================================================
// F11 — Zero If-Match PUTs & Definitive-4xx Cleanup Matrix
// ============================================================================

#[tokio::test]
async fn t1_f11_05_cli_encrypt_update_share_rotate_all_zero_if_match_100pct_if_none_match_star() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_f11_05", "dev_alice_f11_05", true, true)
        .await;
    let bob = h
        .create_actor("bob_f11_05", "dev_bob_f11_05", false, true)
        .await;
    let ws_id = h.create_workspace(&alice, "F11 Zero IfMatch WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    h.counters.reset();

    // 1. encrypt (regular + restricted)
    let enc = h
        .encrypt_doc(&alice, &ws_id, "/docs/team.txt", b"v1-team")
        .await
        .unwrap()
        .json();
    let doc_id = enc["resource_id"].as_str().unwrap().to_owned();
    let enc_r = h
        .encrypt_doc_opt(
            &alice,
            &ws_id,
            "/docs/restricted.txt",
            b"v1-restricted",
            true,
        )
        .await
        .unwrap()
        .json();
    let restricted_id = enc_r["resource_id"].as_str().unwrap().to_owned();

    // 2. update
    let upd = h
        .update_doc(&alice, &ws_id, &doc_id, b"v2-team-updated")
        .await
        .unwrap()
        .json();
    assert_ne!(
        upd["opaque_blob_id"].as_str().unwrap(),
        enc["opaque_blob_id"].as_str().unwrap()
    );

    // 3. share
    let _ = h
        .share_doc(&alice, &ws_id, &restricted_id, &bob.user_id)
        .await
        .unwrap();

    // 4. workspace rotate-wkek + workspace rotate-all
    let rot_wkek = h.rotate_wkek(&alice, &ws_id, None).await.unwrap().json();
    assert_eq!(rot_wkek["new_wk_version"], 2);
    let rot_all = h.rotate_all(&alice, &ws_id).await.unwrap().json();
    assert!(rot_all["rotated_documents"].as_u64().unwrap() >= 1);

    let dav_st = h.dav.lock();
    assert!(
        !dav_st.puts.is_empty(),
        "expected WebDAV PUT calls across encrypt/update/share/rotate-all"
    );
    assert_eq!(
        dav_st.if_match_put_count(),
        0,
        "CLI MUST emit ZERO If-Match PUTs across encrypt/update/share/rotate-all"
    );
    assert_eq!(
        dav_st.if_none_match_star_put_count(),
        dav_st.puts.len(),
        "100% of CLI WebDAV PUTs MUST use If-None-Match: *"
    );
    assert!(
        h.counters.post_commitment.load(Ordering::SeqCst) >= 2,
        "expected POST .../commitment CAS calls for manifest/doc updates"
    );
}

#[test]
fn t2_f11_01_cli_error_is_definitive_server_rejection_exact_http_status_matrix() {
    for definitive_status in [400u16, 401, 403, 404, 409, 422] {
        let err = CliError::Server {
            status: definitive_status,
            code: "TEST_ERR".to_owned(),
            message: "definitive".to_owned(),
            retry_after_seconds: None,
        };
        assert!(
            err.is_definitive_server_rejection(),
            "HTTP {definitive_status} MUST be a definitive server rejection"
        );
    }

    for ambiguous_status in [408u16, 429, 500, 502, 503, 504] {
        let err = CliError::Server {
            status: ambiguous_status,
            code: "AMBIGUOUS".to_owned(),
            message: "ambiguous".to_owned(),
            retry_after_seconds: Some(5),
        };
        assert!(
            !err.is_definitive_server_rejection(),
            "HTTP {ambiguous_status} MUST NOT be treated as definitive server rejection"
        );
    }

    // Transport / I/O errors are never definitive server rejections
    let io_err = CliError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "connection reset",
    ));
    assert!(!io_err.is_definitive_server_rejection());
    let cap_err = CliError::CapabilityDenied("local failure".to_owned());
    assert!(!cap_err.is_definitive_server_rejection());
}

#[tokio::test]
async fn t2_f11_02_cli_preserve_staged_blob_on_408_429_500_503() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_f11_02", "dev_alice_f11_02", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "F11 Preserve Staged WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_man_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_man_path = ReplayMockDavState::blob_path(&ws_id, &old_man_blob);

    for status in [
        StatusCode::REQUEST_TIMEOUT,       // 408
        StatusCode::TOO_MANY_REQUESTS,     // 429
        StatusCode::INTERNAL_SERVER_ERROR, // 500
        StatusCode::SERVICE_UNAVAILABLE,   // 503
    ] {
        let puts_before = h.dav.lock().puts.len();
        let deletes_before = h.dav.lock().deletes.len();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/commitment") {
                return Some((
                    status,
                    json!({
                        "error": {
                            "code": "TRANSIENT_FAILURE",
                            "message": format!("injected ambiguous HTTP {}", status.as_u16())
                        }
                    }),
                ));
            }
            None
        });

        let err = h
            .encrypt_doc(
                &alice,
                &ws_id,
                &format!("/ambiguous_{}.txt", status.as_u16()),
                b"preserve-staged-blob-payload",
            )
            .await
            .unwrap_err();
        h.clear_interceptor();

        assert!(
            matches!(err, CliError::Server { status: s, .. } if s == status.as_u16()),
            "expected HTTP {} error, got {err:?}",
            status.as_u16()
        );
        let dav_st = h.dav.lock();
        let new_puts: Vec<_> = dav_st.puts[puts_before..].iter().collect();
        assert!(
            !new_puts.is_empty(),
            "staged blob must have been PUT before commitment failure"
        );
        let staged_man_path = &new_puts.last().unwrap().path;
        assert_eq!(
            dav_st.deletes.len(),
            deletes_before,
            "HTTP {} MUST preserve staged blob (0 deletes!)",
            status.as_u16()
        );
        assert!(
            dav_st.blobs.contains_key(staged_man_path),
            "staged blob {staged_man_path} MUST remain present in DAV after HTTP {}",
            status.as_u16()
        );
        assert!(
            dav_st.blobs.contains_key(&old_man_path),
            "old live manifest blob MUST remain untouched after HTTP {}",
            status.as_u16()
        );
    }
}

#[tokio::test]
async fn t2_f11_03_cli_delete_staged_blob_on_definitive_403_400_409() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_f11_03", "dev_alice_f11_03", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "F11 Definitive Delete WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_man_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_man_path = ReplayMockDavState::blob_path(&ws_id, &old_man_blob);

    for (status, code) in [
        (StatusCode::FORBIDDEN, "FORBIDDEN"),
        (StatusCode::BAD_REQUEST, "BLOB_COMMITMENT_INVALID"),
        (StatusCode::CONFLICT, ERR_COMMITMENT_CONFLICT),
    ] {
        let puts_before = h.dav.lock().puts.len();
        let deletes_before = h.dav.lock().deletes.len();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/commitment") {
                return Some((
                    status,
                    json!({
                        "error": {
                            "code": code,
                            "message": format!("injected definitive HTTP {}", status.as_u16())
                        }
                    }),
                ));
            }
            None
        });

        let err = h
            .encrypt_doc(
                &alice,
                &ws_id,
                &format!("/definitive_{}.txt", status.as_u16()),
                b"delete-staged-blob-payload",
            )
            .await
            .unwrap_err();
        h.clear_interceptor();

        assert!(
            matches!(err, CliError::Server { status: s, .. } if s == status.as_u16()),
            "expected HTTP {} error, got {err:?}",
            status.as_u16()
        );
        let dav_st = h.dav.lock();
        let new_puts: Vec<_> = dav_st.puts[puts_before..].iter().collect();
        let staged_man_path = &new_puts.last().unwrap().path;
        assert!(
            dav_st.deletes.len() > deletes_before,
            "definitive HTTP {} MUST delete uncommitted staged blob",
            status.as_u16()
        );
        assert!(
            dav_st.deletes[deletes_before..].contains(staged_man_path),
            "definitive HTTP {} MUST delete staged blob {staged_man_path}",
            status.as_u16()
        );
        assert!(
            !dav_st.blobs.contains_key(staged_man_path),
            "staged blob {staged_man_path} MUST be removed from DAV after definitive HTTP {}",
            status.as_u16()
        );
        assert!(
            dav_st.blobs.contains_key(&old_man_path),
            "old live manifest blob MUST remain untouched"
        );
    }
}

#[tokio::test]
async fn t2_f11_05_cli_exhausted_manifest_retries_clean_staged_blobs_and_surface_commitment_conflict()
 {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_f11_05_exh", "dev_alice_f11_05_exh", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "F11 Exhausted Retries WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_man_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_man_path = ReplayMockDavState::blob_path(&ws_id, &old_man_blob);

    h.counters.reset();
    let puts_before = h.dav.lock().puts.len();
    let deletes_before = h.dav.lock().deletes.len();
    h.set_interceptor(|method, path| {
        if method == "POST"
            && path.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"))
        {
            return Some((
                StatusCode::CONFLICT,
                json!({
                    "error": {
                        "code": ERR_COMMITMENT_CONFLICT,
                        "message": "persistent CAS conflict on manifest"
                    }
                }),
            ));
        }
        None
    });

    let err = h
        .encrypt_doc(&alice, &ws_id, "/exhausted.txt", b"exhausted-retries-body")
        .await
        .unwrap_err();
    h.clear_interceptor();

    assert!(
        err.has_error_code(ERR_COMMITMENT_CONFLICT),
        "exhausted retries must surface COMMITMENT_CONFLICT, got {err:?}"
    );
    let err_str = err.to_string();
    assert!(!err_str.contains(&alice.dev_passphrase));
    assert!(!err_str.contains(&alice.root_passphrase));

    let attempts = h.counters.post_commitment.load(Ordering::SeqCst);
    assert!(
        attempts >= 2,
        "expected multiple manifest CAS retry attempts, got {attempts}"
    );

    let dav_st = h.dav.lock();
    assert_eq!(dav_st.if_match_put_count(), 0);
    // Every staged manifest blob created during the retries must have been cleaned up!
    let staged_manifest_puts: Vec<_> = dav_st.puts[puts_before..]
        .iter()
        .skip(1) // skip the initial document blob PUT
        .collect();
    assert_eq!(staged_manifest_puts.len(), attempts);
    for p in &staged_manifest_puts {
        assert!(
            dav_st.deletes[deletes_before..].contains(&p.path),
            "every staged manifest blob {} MUST be cleaned up on exhausted retries",
            p.path
        );
        assert!(!dav_st.blobs.contains_key(&p.path));
    }
    assert!(
        dav_st.blobs.contains_key(&old_man_path),
        "live manifest blob MUST remain untouched after exhausted retries"
    );
}

// ============================================================================
// F12 — WorkspaceStateStore v2 Monotonic Pins (T1-F12-01..04 & T2-F12-01..05)
// ============================================================================

#[test]
fn t1_f12_01_to_04_workspace_state_v2_pins_0600_monotonic_upgrade_and_merge() {
    let dir = TempDir::new().unwrap();
    let sess_store = SessionStore::new(dir.path().to_path_buf());
    let ws_store = WorkspaceStateStore::from_session_store(&sess_store);
    let ws_id = WorkspaceId::new("ws_f12_happy_0001").unwrap();
    let now = Utc::now();

    // T1-F12-01: Persist v2 pins with 0o600 permissions on Unix
    let pin_man_1 = ResourceCommitmentPinV2 {
        highest_revision: 1,
        last_blob_sha256_hex: "aa".repeat(32),
        last_commitment_authority_seq: Some(1),
        last_key_version: Some(1),
    };
    persist_resource_commitment_pin(
        &ws_store,
        &ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        &pin_man_1,
        Some("blob_man_1"),
        now,
    )
    .unwrap();

    let state_path = ws_store.state_path(&ws_id);
    assert!(
        state_path.is_file(),
        "workspace state file must exist on disk"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "workspace state file must be 0o600");
    }
    let loaded = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
    assert_eq!(loaded.version, WORKSPACE_STATE_VERSION_V2);
    assert_eq!(
        loaded.security_pin.manifest_commitment_pin(),
        Some(&pin_man_1)
    );

    // T1-F12-02: Monotonic advancement rev 1 -> 2 -> 3 across independent doc and manifest pins
    for (rev, byte) in [(1u64, "11"), (2, "22"), (3, "33")] {
        let doc_pin = ResourceCommitmentPinV2 {
            highest_revision: rev,
            last_blob_sha256_hex: byte.repeat(32),
            last_commitment_authority_seq: Some(rev),
            last_key_version: Some(1),
        };
        persist_resource_commitment_pin(&ws_store, &ws_id, "res_doc_a", &doc_pin, None, now)
            .unwrap();
    }
    let sibling_pin = ResourceCommitmentPinV2 {
        highest_revision: 2,
        last_blob_sha256_hex: "44".repeat(32),
        last_commitment_authority_seq: Some(1),
        last_key_version: Some(1),
    };
    persist_resource_commitment_pin(&ws_store, &ws_id, "res_doc_b", &sibling_pin, None, now)
        .unwrap();

    let after_adv = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
    assert_eq!(
        after_adv
            .security_pin
            .resource_commitment_pin("res_doc_a")
            .unwrap()
            .highest_revision,
        3
    );
    assert_eq!(
        after_adv
            .security_pin
            .resource_commitment_pin("res_doc_b")
            .unwrap()
            .highest_revision,
        2
    );
    assert_eq!(
        after_adv
            .security_pin
            .manifest_commitment_pin()
            .unwrap()
            .highest_revision,
        1
    );

    // T1-F12-03: Pre-Story-4 version == 2 JSON without `resource_commitment_pins` loads cleanly & upgrades
    let ws_upgrade = WorkspaceId::new("ws_f12_pre_story4_v2").unwrap();
    let pre_s4_path = ws_store.state_path(&ws_upgrade);
    let pre_s4_json = json!({
        "version": 2,
        "workspace_id": ws_upgrade.as_str(),
        "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
        "manifest_blob_id": "blob_pre_s4",
        "mounted_at": now.to_rfc3339(),
        "authority_genesis_hash_hex": "ab".repeat(32),
        "genesis_wk_version": 1,
        "last_authority_seq": 1,
        "last_authority_statement_hash_hex": "ab".repeat(32)
    });
    fs::write(
        &pre_s4_path,
        serde_json::to_vec_pretty(&pre_s4_json).unwrap(),
    )
    .unwrap();
    let mut upgraded = ws_store.load_optional_v2(&ws_upgrade).unwrap().unwrap();
    assert_eq!(
        upgraded.security_pin.authority_genesis_hash_hex.as_deref(),
        Some("ab".repeat(32).as_str())
    );
    assert!(upgraded.security_pin.resource_commitment_pins.is_empty());
    upgraded
        .security_pin
        .record_resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID, pin_man_1.clone())
        .unwrap();
    ws_store.save_v2(&ws_upgrade, &upgraded).unwrap();
    let reloaded_up = ws_store.load_optional_v2(&ws_upgrade).unwrap().unwrap();
    assert_eq!(
        reloaded_up.security_pin.manifest_commitment_pin(),
        Some(&pin_man_1)
    );

    // T1-F12-04: Monotonic merge preserves higher on-disk pins AND legacy 6-field save() preserves resource_commitment_pins
    let stale_doc_pin = ResourceCommitmentPinV2 {
        highest_revision: 1,
        last_blob_sha256_hex: "11".repeat(32),
        last_commitment_authority_seq: Some(1),
        last_key_version: Some(1),
    };
    persist_resource_commitment_pin(&ws_store, &ws_id, "res_doc_a", &stale_doc_pin, None, now)
        .unwrap();
    let after_clamp = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
    assert_eq!(
        after_clamp
            .security_pin
            .resource_commitment_pin("res_doc_a")
            .unwrap()
            .highest_revision,
        3,
        "persist_resource_commitment_pin must clamp stale revision monotonically"
    );

    // Legacy 6-field `save()` must preserve existing `resource_commitment_pins`!
    let legacy_6field = LocalWorkspaceState {
        version: WORKSPACE_STATE_VERSION_V1,
        workspace_id: ws_id.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        manifest_blob_id: Some("blob_man_updated".to_owned()),
        mounted_at: now,
        pending_wkek_envelopes: Vec::new(),
    };
    ws_store.save(&ws_id, &legacy_6field).unwrap();
    let after_legacy_save = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
    assert_eq!(
        after_legacy_save
            .security_pin
            .resource_commitment_pin("res_doc_a")
            .unwrap()
            .highest_revision,
        3,
        "legacy 6-field save() MUST preserve existing resource_commitment_pins"
    );
    assert_eq!(
        after_legacy_save
            .security_pin
            .resource_commitment_pin("res_doc_b")
            .unwrap()
            .highest_revision,
        2
    );
    assert_eq!(
        after_legacy_save.manifest_blob_id.as_deref(),
        Some("blob_man_updated")
    );
}

#[test]
fn t2_f12_01_to_05_workspace_state_v2_boundaries_corrupt_malformed_regression_symlink_oversized() {
    let dir = TempDir::new().unwrap();
    let sess_store = SessionStore::new(dir.path().to_path_buf());
    let ws_store = WorkspaceStateStore::from_session_store(&sess_store);
    let now = Utc::now();

    // T2-F12-01: Corrupt version (0, 3) and mismatched workspace_id rejected
    for bad_ver in [0u16, 3, 99] {
        let ws = WorkspaceId::new(format!("ws_f12_badver_{bad_ver}")).unwrap();
        let path = ws_store.state_path(&ws);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            serde_json::to_vec(&json!({
                "version": bad_ver,
                "workspace_id": ws.as_str(),
                "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "mounted_at": now.to_rfc3339(),
                "security_pin": {}
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            ws_store.load_optional_v2(&ws).is_err(),
            "version={bad_ver} MUST fail closed"
        );
    }
    let ws_mismatch = WorkspaceId::new("ws_f12_mismatch_expected").unwrap();
    let mismatch_path = ws_store.state_path(&ws_mismatch);
    fs::write(
        &mismatch_path,
        serde_json::to_vec(&json!({
            "version": 2,
            "workspace_id": "ws_f12_mismatch_other",
            "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "mounted_at": now.to_rfc3339(),
            "security_pin": {}
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(ws_store.load_optional_v2(&ws_mismatch).is_err());

    // T2-F12-02: Malformed hex (short, uppercase, non-hex) and highest_revision == 0 rejected
    for (idx, (rev, hex_str)) in [
        (0u64, "aa".repeat(32)),
        (1, "aa".repeat(31)),
        (1, "AA".repeat(32)),
        (1, "zz".repeat(32)),
    ]
    .into_iter()
    .enumerate()
    {
        let ws = WorkspaceId::new(format!("ws_f12_badpin_{idx}")).unwrap();
        let path = ws_store.state_path(&ws);
        fs::write(
            &path,
            serde_json::to_vec(&json!({
                "version": 2,
                "workspace_id": ws.as_str(),
                "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
                "mounted_at": now.to_rfc3339(),
                "resource_commitment_pins": {
                    "res_doc_x": {
                        "highest_revision": rev,
                        "last_blob_sha256_hex": hex_str,
                        "last_commitment_authority_seq": 1
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            ws_store.load_optional_v2(&ws).is_err(),
            "malformed pin case {idx} (rev={rev}) MUST fail closed"
        );
    }

    // T2-F12-03: Attempted regression in save_v2 blocked fail-closed & on-disk pin never regresses
    let ws_reg = WorkspaceId::new("ws_f12_regression").unwrap();
    let high_pin = ResourceCommitmentPinV2 {
        highest_revision: 5,
        last_blob_sha256_hex: "55".repeat(32),
        last_commitment_authority_seq: Some(4),
        last_key_version: Some(2),
    };
    persist_resource_commitment_pin(&ws_store, &ws_reg, "res_doc_reg", &high_pin, None, now)
        .unwrap();

    let mut lower_rev_state = LocalWorkspaceStateV2 {
        version: WORKSPACE_STATE_VERSION_V2,
        workspace_id: ws_reg.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        manifest_blob_id: None,
        mounted_at: now,
        pending_wkek_envelopes: Vec::new(),
        security_pin: WorkspaceSecurityPinV2::default(),
    };
    lower_rev_state
        .security_pin
        .resource_commitment_pins
        .insert(
            "res_doc_reg".to_owned(),
            ResourceCommitmentPinV2 {
                highest_revision: 4,
                last_blob_sha256_hex: "44".repeat(32),
                last_commitment_authority_seq: Some(4),
                last_key_version: Some(2),
            },
        );
    let reg_err = ws_store.save_v2(&ws_reg, &lower_rev_state).unwrap_err();
    assert!(
        reg_err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "save_v2 revision regression must fail closed with BLOB_ROLLBACK_DETECTED, got {reg_err:?}"
    );
    let still_high = ws_store.load_optional_v2(&ws_reg).unwrap().unwrap();
    assert_eq!(
        still_high
            .security_pin
            .resource_commitment_pin("res_doc_reg")
            .unwrap()
            .highest_revision,
        5
    );

    // T2-F12-04: Unix O_NOFOLLOW symlink trap on workspace state file
    #[cfg(unix)]
    {
        let ws_sym = WorkspaceId::new("ws_f12_symlink").unwrap();
        let decoy = dir.path().join("decoy_secret.json");
        fs::write(&decoy, b"DO_NOT_READ_OR_OVERWRITE").unwrap();
        let sym_path = ws_store.state_path(&ws_sym);
        fs::create_dir_all(sym_path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&decoy, &sym_path).unwrap();
        assert!(
            ws_store.load_optional_v2(&ws_sym).is_err(),
            "loading symlink workspace state file MUST fail closed"
        );
        assert!(
            persist_resource_commitment_pin(&ws_store, &ws_sym, "res_x", &high_pin, None, now)
                .is_err(),
            "saving through symlink workspace state file MUST fail closed"
        );
        assert_eq!(fs::read(&decoy).unwrap(), b"DO_NOT_READ_OR_OVERWRITE");
    }

    // T2-F12-05: Oversized workspace state file (> 4 MiB) fails closed
    let ws_big = WorkspaceId::new("ws_f12_oversized").unwrap();
    let big_path = ws_store.state_path(&ws_big);
    fs::create_dir_all(big_path.parent().unwrap()).unwrap();
    fs::write(&big_path, vec![b' '; MAX_WORKSPACE_STATE_FILE_BYTES + 1]).unwrap();
    assert!(
        ws_store.load_optional_v2(&ws_big).is_err(),
        "oversized workspace state file (> 4 MiB) MUST fail closed"
    );
}

// ============================================================================
// F13 — Centralized commitment.rs Verification (T1-F13-01..05 & T2-F13-01..06)
// ============================================================================

#[tokio::test]
async fn t1_f13_01_to_05_centralized_commitment_verification_happy_paths() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_f13_t1", "dev_alice_f13_t1", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "F13 Happy WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let dev_id = DeviceId::new(&alice.device_id).unwrap();

    // Create rev 1 doc
    let enc = h
        .encrypt_doc(&alice, &ws_id, "/f13.txt", b"rev1-body")
        .await
        .unwrap()
        .json();
    let doc_res = ResourceId::new(enc["resource_id"].as_str().unwrap()).unwrap();
    let rev1_blob = enc["opaque_blob_id"].as_str().unwrap().to_owned();
    let rev1_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &rev1_blob))
        .unwrap()
        .bytes
        .clone();

    let (api, store, sess, _reg) = h.authed_api_for(&alice).await;
    let authority = fetch_and_verify_workspace_authority(&api, &sess, &ws_core, None)
        .await
        .unwrap();

    // T1-F13-01: Fresh committed doc (rev 1)
    let ret1 = ephemeral_retrieve_verified(
        &api,
        &store,
        &sess,
        None,
        &ws_core,
        &doc_res,
        &dev_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    let out1 = verify_fetched_blob_commitment(
        &api,
        &store,
        &sess,
        &ws_core,
        &doc_res,
        &rev1_bytes,
        &rev1_blob,
        &rev1_blob,
        &ret1,
        Some(&authority),
        None,
        false,
        false,
        h.clock.now(),
    )
    .await
    .unwrap();
    assert_eq!(out1.expected_server_revision, Some(1));
    assert_eq!(out1.blob_sha256_hex, sha256_hex_lowercase(&rev1_bytes));

    // T1-F13-02: Committed manifest (verify_fetched_blob_commitment + verify_opened_manifest_commitment)
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let ret_man = ephemeral_retrieve_verified(
        &api,
        &store,
        &sess,
        None,
        &ws_core,
        &man_res,
        &dev_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    let man_blob_id = ret_man.current_blob_id.clone();
    let man_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &man_blob_id))
        .unwrap()
        .bytes
        .clone();
    let man_out = verify_fetched_blob_commitment(
        &api,
        &store,
        &sess,
        &ws_core,
        &man_res,
        &man_bytes,
        &man_blob_id,
        &man_blob_id,
        &ret_man,
        Some(&authority),
        None,
        false,
        false,
        h.clock.now(),
    )
    .await
    .unwrap();
    let man_pin = verify_opened_manifest_commitment(
        &store,
        &ws_core,
        man_out.expected_server_revision.unwrap(),
        man_out.expected_server_revision,
        &man_out.blob_sha256_hex,
        man_out.commitment_authority_seq,
        Some(ret_man.current_key_version),
        Some(&man_blob_id),
        h.clock.now(),
    )
    .unwrap();
    assert_eq!(
        man_pin.highest_revision,
        man_out.expected_server_revision.unwrap()
    );

    // T1-F13-03: Single-step rev 1 -> 2 with matching prev_blob_sha256
    let upd2 = h
        .update_doc(&alice, &ws_id, doc_res.as_str(), b"rev2-body")
        .await
        .unwrap()
        .json();
    let rev2_blob = upd2["opaque_blob_id"].as_str().unwrap().to_owned();
    let rev2_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &rev2_blob))
        .unwrap()
        .bytes
        .clone();
    let ret2 = ephemeral_retrieve_verified(
        &api,
        &store,
        &sess,
        None,
        &ws_core,
        &doc_res,
        &dev_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    let out2 = verify_fetched_blob_commitment(
        &api,
        &store,
        &sess,
        &ws_core,
        &doc_res,
        &rev2_bytes,
        &rev2_blob,
        &rev2_blob,
        &ret2,
        Some(&authority),
        None,
        false,
        false,
        h.clock.now(),
    )
    .await
    .unwrap();
    assert_eq!(out2.expected_server_revision, Some(2));

    // T1-F13-04: Multi-step revision jump (local pin at rev 2 -> server advances to rev 5)
    let mut rev5_blob = String::new();
    for step in 3..=5u64 {
        let u = h
            .update_doc(
                &alice,
                &ws_id,
                doc_res.as_str(),
                format!("rev{step}-body").as_bytes(),
            )
            .await
            .unwrap()
            .json();
        rev5_blob = u["opaque_blob_id"].as_str().unwrap().to_owned();
    }
    let rev5_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &rev5_blob))
        .unwrap()
        .bytes
        .clone();
    let ret5 = ephemeral_retrieve_verified(
        &api,
        &store,
        &sess,
        None,
        &ws_core,
        &doc_res,
        &dev_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    let roster_resp = api
        .get_historical_signer_roster(
            &sess.access_token,
            &ws_core,
            &UserId::new(&alice.user_id).unwrap(),
            None,
            None,
        )
        .await
        .unwrap();
    let roster_stmts: Vec<_> = roster_resp
        .statements
        .iter()
        .map(|s| s.to_statement().unwrap())
        .collect();
    let pin_at_rev2 = out2.verified_commitment_pin.as_ref().unwrap();
    let out5 = verify_fetched_blob_commitment_sync(
        &ws_core,
        &doc_res,
        &rev5_bytes,
        &rev5_blob,
        &rev5_blob,
        &ret5,
        Some(pin_at_rev2),
        Some(1),
        Some(&authority),
        Some(&roster_stmts),
        None,
        false,
        false,
    )
    .unwrap();
    assert_eq!(out5.expected_server_revision, Some(5));

    // T1-F13-05: Legacy uncommitted rev=7 manifest succeeds while enforcing >= local_pin
    let legacy_pin = ResourceCommitmentPinV2 {
        highest_revision: 6,
        last_blob_sha256_hex: "66".repeat(32),
        last_commitment_authority_seq: None,
        last_key_version: Some(1),
    };
    let opened_legacy = verify_opened_manifest_commitment_sync(
        &ws_core,
        7,
        None,
        &"77".repeat(32),
        None,
        Some(1),
        Some(&legacy_pin),
    )
    .unwrap();
    assert_eq!(opened_legacy.highest_revision, 7);
    assert!(opened_legacy.last_commitment_authority_seq.is_none());
}

#[tokio::test]
async fn t2_f13_01_to_06_centralized_commitment_verification_boundaries_and_downgrade() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_f13_t2", "dev_alice_f13_t2", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "F13 Boundary WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let dev_id = DeviceId::new(&alice.device_id).unwrap();

    let enc = h
        .encrypt_doc(&alice, &ws_id, "/f13_b.txt", b"boundary-v1")
        .await
        .unwrap()
        .json();
    let doc_res = ResourceId::new(enc["resource_id"].as_str().unwrap()).unwrap();
    let upd = h
        .update_doc(&alice, &ws_id, doc_res.as_str(), b"boundary-v2")
        .await
        .unwrap()
        .json();
    let rev2_blob = upd["opaque_blob_id"].as_str().unwrap().to_owned();
    let rev2_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &rev2_blob))
        .unwrap()
        .bytes
        .clone();

    let (api, store, sess, _reg) = h.authed_api_for(&alice).await;
    let authority = fetch_and_verify_workspace_authority(&api, &sess, &ws_core, None)
        .await
        .unwrap();
    let ret2 = ephemeral_retrieve_verified(
        &api,
        &store,
        &sess,
        None,
        &ws_core,
        &doc_res,
        &dev_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    let roster_resp = api
        .get_historical_signer_roster(
            &sess.access_token,
            &ws_core,
            &UserId::new(&alice.user_id).unwrap(),
            None,
            None,
        )
        .await
        .unwrap();
    let roster_stmts: Vec<_> = roster_resp
        .statements
        .iter()
        .map(|s| s.to_statement().unwrap())
        .collect();

    // T2-F13-01: 1-bit ciphertext flip -> BLOB_ROLLBACK_DETECTED before decryption
    let mut flipped = rev2_bytes.clone();
    flipped[0] ^= 0x01;
    let err1 = verify_fetched_blob_commitment_sync(
        &ws_core,
        &doc_res,
        &flipped,
        &rev2_blob,
        &rev2_blob,
        &ret2,
        None,
        Some(1),
        Some(&authority),
        Some(&roster_stmts),
        None,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        err1.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "got {err1:?}"
    );

    // T2-F13-02: actual_blob_id != expected_blob_id -> BLOB_ROLLBACK_DETECTED
    let err2 = verify_fetched_blob_commitment_sync(
        &ws_core,
        &doc_res,
        &rev2_bytes,
        &rev2_blob,
        "blob_wrong_metadata_id",
        &ret2,
        None,
        Some(1),
        Some(&authority),
        Some(&roster_stmts),
        None,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        err2.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "got {err2:?}"
    );

    // T2-F13-03: Revision regression (expected_revision=2 < local_pin.highest_revision=3)
    let higher_pin = ResourceCommitmentPinV2 {
        highest_revision: 3,
        last_blob_sha256_hex: "33".repeat(32),
        last_commitment_authority_seq: Some(1),
        last_key_version: Some(1),
    };
    let err3 = verify_fetched_blob_commitment_sync(
        &ws_core,
        &doc_res,
        &rev2_bytes,
        &rev2_blob,
        &rev2_blob,
        &ret2,
        Some(&higher_pin),
        Some(1),
        Some(&authority),
        Some(&roster_stmts),
        None,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        err3.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "got {err3:?}"
    );

    // T2-F13-04: Same-revision equivocation (rev=2, different sha256)
    let equiv_pin = ResourceCommitmentPinV2 {
        highest_revision: 2,
        last_blob_sha256_hex: "ee".repeat(32),
        last_commitment_authority_seq: Some(1),
        last_key_version: Some(1),
    };
    let err4 = verify_fetched_blob_commitment_sync(
        &ws_core,
        &doc_res,
        &rev2_bytes,
        &rev2_blob,
        &rev2_blob,
        &ret2,
        Some(&equiv_pin),
        Some(1),
        Some(&authority),
        Some(&roster_stmts),
        None,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        err4.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "got {err4:?}"
    );

    // T2-F13-05a: authority_seq regression (< local_pin.last_commitment_authority_seq)
    let higher_auth_pin = ResourceCommitmentPinV2 {
        highest_revision: 1,
        last_blob_sha256_hex: ret2.prev_blob_sha256_hex.clone().unwrap(),
        last_commitment_authority_seq: Some(5),
        last_key_version: Some(1),
    };
    let err5a = verify_fetched_blob_commitment_sync(
        &ws_core,
        &doc_res,
        &rev2_bytes,
        &rev2_blob,
        &rev2_blob,
        &ret2,
        Some(&higher_auth_pin),
        Some(1),
        Some(&authority),
        Some(&roster_stmts),
        None,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        err5a.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "got {err5a:?}"
    );

    // T2-F13-05b: Future out-of-range authority_seq > latest_authority_seq
    let mut future_ret = ret2.clone();
    let latest_auth_seq = authority.statements.last().unwrap().authority_seq;
    future_ret.commitment_authority_seq = Some(latest_auth_seq + 10);
    let err5b = verify_fetched_blob_commitment_sync(
        &ws_core,
        &doc_res,
        &rev2_bytes,
        &rev2_blob,
        &rev2_blob,
        &future_ret,
        None,
        Some(1),
        Some(&authority),
        Some(&roster_stmts),
        None,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        err5b.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "got {err5b:?}"
    );

    // T2-F13-05c: Opened manifest.revision != expected_server_revision (when Some) AND < local_pin (even when None!)
    let err5c = verify_opened_manifest_commitment_sync(
        &ws_core,
        4,
        Some(5),
        &"44".repeat(32),
        Some(1),
        Some(1),
        None,
    )
    .unwrap_err();
    assert!(
        err5c.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "got {err5c:?}"
    );
    let man_pin_6 = ResourceCommitmentPinV2 {
        highest_revision: 6,
        last_blob_sha256_hex: "66".repeat(32),
        last_commitment_authority_seq: None,
        last_key_version: Some(1),
    };
    let err5d = verify_opened_manifest_commitment_sync(
        &ws_core,
        5,
        None,
        &"55".repeat(32),
        None,
        Some(1),
        Some(&man_pin_6),
    )
    .unwrap_err();
    assert!(
        err5d.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "legacy manifest revision regression below local pin MUST fail closed, got {err5d:?}"
    );

    // T2-F13-06: Committed-to-uncommitted downgrade rejection (rogue server strips commitment fields on pinned resource)
    let mut stripped_ret = ret2.clone();
    stripped_ret.current_blob_sha256_hex = None;
    stripped_ret.prev_blob_sha256_hex = None;
    stripped_ret.current_revision = None;
    stripped_ret.commitment_signature_algorithm = None;
    stripped_ret.commitment_authority_seq = None;
    stripped_ret.commitment_signer_user_id = None;
    stripped_ret.commitment_signer_root_generation = None;
    stripped_ret.commitment_signer_roster_seq = None;
    stripped_ret.commitment_signer_device_id = None;
    stripped_ret.commitment_signature_b64 = None;
    stripped_ret.commitment_pq_signature_b64 = None;
    stripped_ret.capability_claim.claims.current_blob_sha256_hex = None;
    stripped_ret.capability_claim.claims.current_revision = None;
    let kp_cap = Ed25519KeyPair::from_seed_unchecked(&CAP_SIGNING_SEED).unwrap();
    let stripped_claim_bytes = stripped_ret
        .capability_claim
        .claims
        .canonical_signing_bytes()
        .unwrap();
    stripped_ret.capability_claim.signature_b64 =
        BASE64_STANDARD.encode(kp_cap.sign(&stripped_claim_bytes).as_ref());
    let pinned_committed = ResourceCommitmentPinV2 {
        highest_revision: 2,
        last_blob_sha256_hex: sha256_hex_lowercase(&rev2_bytes),
        last_commitment_authority_seq: Some(1),
        last_key_version: Some(1),
    };
    let err6 = verify_fetched_blob_commitment_sync(
        &ws_core,
        &doc_res,
        &rev2_bytes,
        &rev2_blob,
        &rev2_blob,
        &stripped_ret,
        Some(&pinned_committed),
        Some(1),
        Some(&authority),
        Some(&roster_stmts),
        None,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        err6.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "committed-to-uncommitted downgrade MUST fail closed with BLOB_ROLLBACK_DETECTED, got {err6:?}"
    );
}

// ============================================================================
// F14 — CLI Read Sites, verification_gate & WKEK key_chain Fallback
// ============================================================================

#[tokio::test]
async fn t1_f14_01_02_05_and_t2_f14_05_cli_read_sites_verification_gate_and_wkek_key_chain_fallback()
 {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_f14", "dev_alice_f14", true, true)
        .await;
    let bob = h.create_actor("bob_f14", "dev_bob_f14", false, true).await;
    let ws_id = h.create_workspace(&alice, "F14 Read Sites WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // Create a v1-WKEK doc and a restricted doc
    let doc_v1_plain = b"v1-wkek-encrypted-doc-payload";
    let enc_v1 = h
        .encrypt_doc(&alice, &ws_id, "/docs/v1_doc.txt", doc_v1_plain)
        .await
        .unwrap()
        .json();
    let doc_v1_id = enc_v1["resource_id"].as_str().unwrap().to_owned();
    let enc_restr = h
        .encrypt_doc_opt(&alice, &ws_id, "/docs/restr.txt", b"restr-body", true)
        .await
        .unwrap()
        .json();
    let restr_id = enc_restr["resource_id"].as_str().unwrap().to_owned();

    // T1-F14-01: list, open, update, share, workspace status all succeed & advance pins
    assert_eq!(
        h.list_ws(&alice, &ws_id).await.unwrap().json()["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let opened = h.open_doc(&alice, &ws_id, &doc_v1_id).await.unwrap().json();
    assert_eq!(
        opened["plaintext_sha256"].as_str().unwrap(),
        sha256_hex_lowercase(doc_v1_plain)
    );
    let updated_plain = b"v1-wkek-updated-payload";
    let _ = h
        .update_doc(&alice, &ws_id, &doc_v1_id, updated_plain)
        .await
        .unwrap();
    let _ = h
        .share_doc(&alice, &ws_id, &restr_id, &bob.user_id)
        .await
        .unwrap();
    let st = h.status_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(st["wk_version"], 1);

    // T1-F14-02: Rotate WKEK to v2 (doc_v1_id remains wrapped under WKEK v1 so opening it exercises
    // `unwrap_document_dek_dual_mode` WKEK `key_chain` fallback!)
    let rot = h.rotate_wkek(&alice, &ws_id, None).await.unwrap().json();
    assert_eq!(rot["new_wk_version"], 2);
    let opened_via_chain = h.open_doc(&alice, &ws_id, &doc_v1_id).await.unwrap().json();
    assert_eq!(
        opened_via_chain["plaintext_sha256"].as_str().unwrap(),
        sha256_hex_lowercase(updated_plain)
    );

    // T1-F14-05: Direct verification_gate::verify_and_unlock_workspace_epoch
    let (api, store, sess, reg) = h.authed_api_for(&alice).await;
    let dev_id = DeviceId::new(&alice.device_id).unwrap();
    let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
    let kp = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let man_ret = ephemeral_retrieve_verified(
        &api,
        &store,
        &sess,
        None,
        &ws_core,
        &man_res,
        &dev_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    let unlocked = verify_and_unlock_workspace_epoch(
        &api,
        &store,
        &sess,
        &ws_core,
        &dev_id,
        man_ret,
        &kp,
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
    assert_eq!(unlocked.wk_version, 2);
    unlocked.wkek_key_handle.purge_now();
    unlocked.wkek_buf_handle.purge_now();
    kp.purge_now();

    // T2-F14-05: Stale/tampered manifest injected during CLI `unwrap_document_dek_dual_mode`
    // WKEK `key_chain` fallback MUST fail closed before decryption!
    let live_man_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let live_man_path = ReplayMockDavState::blob_path(&ws_id, &live_man_blob);
    let orig_man_bytes = h
        .dav
        .lock()
        .blobs
        .get(&live_man_path)
        .unwrap()
        .bytes
        .clone();
    let mut tampered_man_bytes = orig_man_bytes.clone();
    tampered_man_bytes[0] ^= 0xff;
    h.dav
        .lock()
        .replay_overrides
        .insert(live_man_path.clone(), tampered_man_bytes);

    let chain_err = h.open_doc(&alice, &ws_id, &doc_v1_id).await.unwrap_err();
    h.dav.lock().replay_overrides.remove(&live_man_path);
    assert!(
        chain_err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED)
            || chain_err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "stale/tampered manifest during WKEK key_chain fallback MUST fail closed, got {chain_err:?}"
    );

    // Confirm rotate-all also succeeds cleanly once honest manifest is restored
    let rot_all = h.rotate_all(&alice, &ws_id).await.unwrap().json();
    assert!(rot_all["rotated_documents"].as_u64().unwrap() >= 1);
}

// ============================================================================
// F18 — CLI Audit Checkpoint Pin/Verify/Anchor/Alias & Rollback Boundaries
// ============================================================================

#[tokio::test]
async fn t1_f18_01_to_05_cli_audit_checkpoint_pin_verify_anchor_json_and_alias() {
    let h = S4Harness::start(2).await;
    let admin = h
        .create_actor("admin_f18_t1", "dev_admin_f18_t1", true, true)
        .await;
    let _ = h.create_workspace(&admin, "F18 Audit WS 1").await;

    // T1-F18-01: `veil admin audit-checkpoint pin --json` writes 0o600 local pin
    h.advance_totp();
    let totp1 = h.totp_code(&admin.totp_secret);
    let mut in1 =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), totp1.as_str()]);
    let pin_res = h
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
            &mut in1,
        )
        .await
        .unwrap();
    // T1-F18-04: `--json` output must not leak secrets
    assert!(!pin_res.stdout.contains(&admin.dev_passphrase));
    assert!(!pin_res.stdout.contains(&admin.root_passphrase));
    assert!(!pin_res.stdout.contains(&totp1));
    let pin_json = pin_res.json();
    assert_eq!(pin_json["status"], "pinned");
    assert_eq!(pin_json["pin_updated"], true);
    let cp1_id = pin_json["verified_checkpoint_id"].as_u64().unwrap();
    assert!(cp1_id >= 1);

    let pin_path = admin.config_dir.join(AUDIT_CHECKPOINT_PIN_FILENAME);
    assert!(pin_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&pin_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "audit checkpoint pin file must be 0o600");
    }

    // Save Format-3 (AuditCheckpointPinFile), Format-2 (AuditCheckpointDto), and Format-1 (SignedAuditCheckpoint) anchor files
    let pin_file: AuditCheckpointPinFile =
        serde_json::from_str(&fs::read_to_string(&pin_path).unwrap()).unwrap();
    let anchor_fmt3 = h.work_dir.path().join("anchor_fmt3.json");
    fs::copy(&pin_path, &anchor_fmt3).unwrap();
    let cp_dto: AuditCheckpointDto = pin_file.last_verified_checkpoint.clone().unwrap();
    let anchor_fmt2 = h.work_dir.path().join("anchor_fmt2.json");
    fs::write(&anchor_fmt2, serde_json::to_vec_pretty(&cp_dto).unwrap()).unwrap();
    let signed_cp = audit_checkpoint_dto_to_signed(&cp_dto).unwrap();
    let anchor_fmt1 = h.work_dir.path().join("anchor_fmt1.json");
    fs::write(&anchor_fmt1, serde_json::to_vec_pretty(&signed_cp).unwrap()).unwrap();

    // Generate more audited mutations so checkpoints advance by >= 2
    let ws2 = h.create_workspace(&admin, "F18 Audit WS 2").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = h
        .encrypt_doc(&admin, &ws2, "/a1.txt", b"audit-a1")
        .await
        .unwrap();
    let _ = h
        .encrypt_doc(&admin, &ws2, "/a2.txt", b"audit-a2")
        .await
        .unwrap();

    // T1-F18-02: `veil admin audit-checkpoint verify` advances monotonically
    h.advance_totp();
    let totp2 = h.totp_code(&admin.totp_secret);
    let mut in2 =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), totp2.as_str()]);
    let ver_res = h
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
            &mut in2,
        )
        .await
        .unwrap();
    assert!(!ver_res.stdout.contains(&admin.dev_passphrase));
    assert!(!ver_res.stdout.contains(&totp2));
    let ver_json = ver_res.json();
    assert_eq!(ver_json["status"], "verified");
    assert_eq!(ver_json["pin_updated"], true);
    let cp_after = ver_json["verified_checkpoint_id"].as_u64().unwrap();
    assert!(
        cp_after >= cp1_id + 2,
        "expected checkpoint advancement >= +2 (from {cp1_id}, got {cp_after})"
    );

    // T1-F18-03: External WORM anchor file verified across all 3 supported anchor JSON formats
    for (idx, anchor_path) in [&anchor_fmt1, &anchor_fmt2, &anchor_fmt3]
        .iter()
        .enumerate()
    {
        h.advance_totp();
        let t = h.totp_code(&admin.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
        let out = h
            .run_cli_no_storage(
                &admin.config_dir,
                &[
                    "--json",
                    "admin",
                    "audit-checkpoint",
                    "verify",
                    "--anchor-file",
                    anchor_path.to_str().unwrap(),
                    "--no-update-pin",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(
            out["status"],
            "verified",
            "anchor format {} failed",
            idx + 1
        );
        assert_eq!(out["external_anchor_checkpoint_id"], cp1_id);
        assert_eq!(out["pin_updated"], false);
    }

    // T1-F18-05: `veil admin audit-verify` shorthand alias
    h.advance_totp();
    let totp_alias = h.totp_code(&admin.totp_secret);
    let mut in_alias =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), totp_alias.as_str()]);
    let alias_json = h
        .run_cli_no_storage(
            &admin.config_dir,
            &[
                "--json",
                "admin",
                "audit-verify",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_alias,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(alias_json["status"], "verified");
    assert!(alias_json["verified_checkpoint_id"].as_u64().unwrap() >= cp_after);
}

#[tokio::test]
async fn t2_f18_01_to_06_cli_audit_checkpoint_rollback_tamper_and_symlink_boundaries() {
    let h = S4Harness::start(2).await;
    let admin = h
        .create_actor("admin_f18_t2", "dev_admin_f18_t2", true, true)
        .await;
    let ws1 = h.create_workspace(&admin, "F18 Tamper WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = h
        .encrypt_doc(&admin, &ws1, "/doc1.txt", b"d1")
        .await
        .unwrap();
    let _ = h
        .encrypt_doc(&admin, &ws1, "/doc2.txt", b"d2")
        .await
        .unwrap();

    // Establish initial pin (at checkpoint >= 3)
    h.advance_totp();
    let t0 = h.totp_code(&admin.totp_secret);
    let mut in0 =
        ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t0.as_str()]);
    let _ = h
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
            &mut in0,
        )
        .await
        .unwrap();

    let pin_path = admin.config_dir.join(AUDIT_CHECKPOINT_PIN_FILENAME);
    let orig_pin_bytes = fs::read(&pin_path).unwrap();
    let orig_pin: AuditCheckpointPinFile = serde_json::from_slice(&orig_pin_bytes).unwrap();
    assert!(orig_pin.last_verified_checkpoint_id >= 2);

    // Generate 2+ more checkpoints so verify has intermediate checkpoints and chain entries
    let _ = h
        .encrypt_doc(&admin, &ws1, "/doc3.txt", b"d3")
        .await
        .unwrap();
    let _ = h
        .encrypt_doc(&admin, &ws1, "/doc4.txt", b"d4")
        .await
        .unwrap();
    let _ = h
        .encrypt_doc(&admin, &ws1, "/doc5.txt", b"d5")
        .await
        .unwrap();

    // Fetch genuine signed checkpoints from the server audit store and construct the real audit
    // checkpoint signing key so rollback/anchor-mismatch/broken-chain attacks pass cryptographic
    // verification and prove the exact target security guards fire (never vacuous signature errors).
    let full_audit_snap = h
        .audit
        .read_audit_checkpoint_snapshot(
            None,
            None,
            Some(1),
            veil_server::DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT,
            veil_server::DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT,
        )
        .await
        .unwrap();
    let cp1_rec = full_audit_snap
        .checkpoints
        .iter()
        .find(|cp| cp.checkpoint_id == 1)
        .expect("checkpoint 1 must exist")
        .clone();
    assert!(
        cp1_rec.checkpoint_id < orig_pin.last_verified_checkpoint_id,
        "checkpoint 1 must strictly precede pinned checkpoint {}",
        orig_pin.last_verified_checkpoint_id
    );
    assert!(
        cp1_rec.head_seq < orig_pin.last_verified_head_seq,
        "checkpoint 1 head_seq {} must strictly precede pinned head_seq {}",
        cp1_rec.head_seq,
        orig_pin.last_verified_head_seq
    );
    let cp1_json = serde_json::to_value(cp1_rec.to_dto()).unwrap();
    let cp1_head_seq = cp1_rec.head_seq;

    let orig_pin_cp = orig_pin
        .last_verified_checkpoint
        .as_ref()
        .map(|dto| audit_checkpoint_dto_to_signed(dto).unwrap())
        .expect("local pin must embed full last_verified_checkpoint");

    let sign_with_audit_key = |unsigned: UnsignedAuditCheckpoint| -> SignedAuditCheckpoint {
        let mut seed_buf = SecretBuffer::zeroed(32, MemoryLockPolicy::BestEffort).unwrap();
        seed_buf.as_mut_slice().copy_from_slice(&AUDIT_SIGNING_SEED);
        let audit_sk = Ed25519SigningKey::from_secret_buffer(seed_buf).unwrap();
        sign_audit_checkpoint(unsigned, &audit_sk).unwrap()
    };
    let signed_cp_to_json = |signed: &SignedAuditCheckpoint| -> Value {
        let captured_at = Utc
            .timestamp_micros(signed.captured_at_micros)
            .single()
            .unwrap();
        serde_json::to_value(AuditCheckpointDto {
            format_version: signed.format_version,
            signature_algorithm: signed.signature_algorithm.as_str().to_owned(),
            checkpoint_id: signed.checkpoint_id,
            head_seq: signed.head_seq,
            head_entry_hash_hex: hex::encode(signed.head_entry_hash),
            prev_checkpoint_hash_hex: hex::encode(signed.prev_checkpoint_hash),
            checkpoint_hash_hex: hex::encode(signed.checkpoint_hash),
            captured_at,
            captured_at_micros: signed.captured_at_micros,
            signer_key_id: signed.signer_key_id.clone(),
            signature_b64: BASE64_STANDARD.encode(signed.signature.as_bytes()),
            pq_signature_b64: None,
            external_anchor_uri: None,
            external_anchor_receipt: None,
        })
        .unwrap()
    };

    // Build a cryptographically valid rewritten checkpoint chain starting at
    // `orig_pin.last_verified_checkpoint_id` with a distinct `head_entry_hash` (so
    // `verify_audit_checkpoint` and all transitions succeed and ONLY `checkpoints_equal_ct` at
    // `admin.rs:695` rejects it).
    let mut alt_head_entry_hash = orig_pin_cp.head_entry_hash;
    alt_head_entry_hash[0] ^= 0xff;
    let alt_anchor_signed = sign_with_audit_key(UnsignedAuditCheckpoint {
        checkpoint_id: orig_pin_cp.checkpoint_id,
        head_seq: orig_pin_cp.head_seq,
        head_entry_hash: alt_head_entry_hash,
        prev_checkpoint_hash: orig_pin_cp.prev_checkpoint_hash,
        captured_at_micros: orig_pin_cp.captured_at_micros,
        signer_key_id: orig_pin_cp.signer_key_id.clone(),
    });
    assert_ne!(
        alt_anchor_signed.checkpoint_hash,
        orig_pin_cp.checkpoint_hash
    );

    // Build a cryptographically valid signed checkpoint with rewound `head_seq < pinned` at
    // `orig_pin.last_verified_checkpoint_id` (passes `verify_audit_checkpoint` AND
    // `signed.head_seq <= snapshot.head_seq`, rejected by anchor comparison).
    let rewound_head_seq = orig_pin.last_verified_head_seq.saturating_sub(1).max(1);
    let rewound_seq_cp = sign_with_audit_key(UnsignedAuditCheckpoint {
        checkpoint_id: orig_pin_cp.checkpoint_id,
        head_seq: rewound_head_seq,
        head_entry_hash: orig_pin_cp.head_entry_hash,
        prev_checkpoint_hash: orig_pin_cp.prev_checkpoint_hash,
        captured_at_micros: orig_pin_cp.captured_at_micros,
        signer_key_id: orig_pin_cp.signer_key_id.clone(),
    });
    let rewound_seq_cp_json = signed_cp_to_json(&rewound_seq_cp);

    let attacks: Vec<(&str, AuditAttackMutator, &str, Option<&str>)> = vec![
        // T2-F18-01: Genuine earlier signed checkpoint `cp1` (`latest.checkpoint_id < pinned`).
        // `verify_audit_checkpoint` passes; ONLY the checkpoint rewind guard (`admin.rs:654`) rejects.
        (
            "t2_f18_01_checkpoint_rewind",
            Box::new(move |b: &mut Value| {
                b["latest_checkpoint"] = cp1_json.clone();
                b["checkpoints"] = json!([cp1_json.clone()]);
                b["head_seq"] = json!(cp1_head_seq);
                b["anchor_checkpoint"] = Value::Null;
                b["anchor_head_entry_hash_hex"] = Value::Null;
                b["chain_entries_segment"] = json!([]);
            }),
            "server audit checkpoint rolled back",
            Some("failed cryptographic verification"),
        ),
        // T2-F18-02: Cryptographically valid rewritten checkpoint chain at `anchor_checkpoint_id`
        // with distinct `checkpoint_hash`. `verify_audit_checkpoint` and all transitions pass;
        // ONLY `checkpoints_equal_ct(db_at_ext, ext)` (`admin.rs:695`) rejects.
        (
            "t2_f18_02_checkpoint_hash_mismatch",
            Box::new(move |b: &mut Value| {
                let mut re_signed_chain: Vec<SignedAuditCheckpoint> = Vec::new();
                let mut prev_hash = alt_anchor_signed.checkpoint_hash;
                re_signed_chain.push(alt_anchor_signed.clone());
                if let Some(arr) = b.get("checkpoints").and_then(Value::as_array) {
                    for item in arr {
                        let dto: AuditCheckpointDto = serde_json::from_value(item.clone()).unwrap();
                        if dto.checkpoint_id <= alt_anchor_signed.checkpoint_id {
                            continue;
                        }
                        let orig = audit_checkpoint_dto_to_signed(&dto).unwrap();
                        let mut seed_buf =
                            SecretBuffer::zeroed(32, MemoryLockPolicy::BestEffort).unwrap();
                        seed_buf.as_mut_slice().copy_from_slice(&AUDIT_SIGNING_SEED);
                        let sk = Ed25519SigningKey::from_secret_buffer(seed_buf).unwrap();
                        let next_cp = sign_audit_checkpoint(
                            UnsignedAuditCheckpoint {
                                checkpoint_id: orig.checkpoint_id,
                                head_seq: orig.head_seq,
                                head_entry_hash: orig.head_entry_hash,
                                prev_checkpoint_hash: prev_hash,
                                captured_at_micros: orig.captured_at_micros,
                                signer_key_id: orig.signer_key_id,
                            },
                            &sk,
                        )
                        .unwrap();
                        prev_hash = next_cp.checkpoint_hash;
                        re_signed_chain.push(next_cp);
                    }
                }
                let chain_json: Vec<Value> =
                    re_signed_chain.iter().map(signed_cp_to_json).collect();
                b["anchor_checkpoint"] = chain_json[0].clone();
                b["anchor_head_entry_hash_hex"] =
                    json!(hex::encode(alt_anchor_signed.head_entry_hash));
                b["latest_checkpoint"] = chain_json.last().unwrap().clone();
                b["checkpoints"] = Value::Array(chain_json);
            }),
            "does not match pinned/external anchor",
            Some("failed cryptographic verification"),
        ),
        // T2-F18-03a (1): Genuine signed checkpoint with lower `head_seq < pinned` matching
        // `snapshot.head_seq` (passes `verify_audit_checkpoint` AND `signed.head_seq <= snapshot.head_seq`).
        (
            "t2_f18_03a_head_seq_rewind_signed",
            Box::new(move |b: &mut Value| {
                b["head_seq"] = json!(rewound_head_seq);
                b["latest_checkpoint"] = rewound_seq_cp_json.clone();
                b["checkpoints"] = json!([rewound_seq_cp_json.clone()]);
                b["anchor_checkpoint"] = rewound_seq_cp_json.clone();
                b["anchor_head_entry_hash_hex"] =
                    json!(hex::encode(rewound_seq_cp.head_entry_hash));
                b["chain_entries_segment"] = json!([]);
            }),
            "conflicts with external anchor",
            Some("failed cryptographic verification"),
        ),
        // T2-F18-03a (2): `snapshot.head_seq < latest_checkpoint.head_seq` downgrade.
        (
            "t2_f18_03a_head_seq_below_checkpoint",
            Box::new(move |b: &mut Value| {
                b["head_seq"] = json!(orig_pin.last_verified_head_seq.saturating_sub(1));
            }),
            "exceeds snapshot head_seq",
            Some("failed cryptographic verification"),
        ),
        // T2-F18-03b: anchor_head_entry_hash_hex != pinned_head_entry_hash
        (
            "t2_f18_03b_anchor_head_entry_hash_mismatch",
            Box::new(|b: &mut Value| {
                b["anchor_head_entry_hash_hex"] = json!("de".repeat(32));
            }),
            "entry_hash",
            Some("failed cryptographic verification"),
        ),
        // T2-F18-04a: Tampered chain_entries_segment (mutated entry)
        (
            "t2_f18_04a_tampered_chain_segment",
            Box::new(|b: &mut Value| {
                if let Some(arr) = b
                    .get_mut("chain_entries_segment")
                    .and_then(Value::as_array_mut)
                    && let Some(first) = arr.first_mut()
                {
                    first["reason_code"] = json!("TAMPERED_REASON");
                }
            }),
            "entry_hash mismatch",
            Some("failed cryptographic verification"),
        ),
        // T2-F18-04b: Forged SignedAuditCheckpoint signature
        (
            "t2_f18_04b_forged_checkpoint_signature",
            Box::new(|b: &mut Value| {
                let forged = BASE64_STANDARD.encode([0x42u8; 64]);
                if let Some(latest) = b
                    .get_mut("latest_checkpoint")
                    .and_then(Value::as_object_mut)
                {
                    latest.insert("signature_b64".to_owned(), json!(forged.clone()));
                }
                if let Some(arr) = b.get_mut("checkpoints").and_then(Value::as_array_mut)
                    && let Some(last) = arr.last_mut()
                {
                    last["signature_b64"] = json!(forged);
                }
            }),
            "failed cryptographic verification",
            None,
        ),
        // T2-F18-05: Broken `prev_checkpoint_hash` link in intermediate `checkpoints` re-signed
        // with `AUDIT_SIGNING_SEED` so `verify_audit_checkpoint` succeeds and ONLY
        // `verify_audit_checkpoint_transition` (`admin.rs:522`) rejects the broken chain link.
        (
            "t2_f18_05_broken_prev_checkpoint_hash",
            Box::new(move |b: &mut Value| {
                let last_val = b
                    .get("checkpoints")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.last())
                    .cloned()
                    .expect("checkpoints must be non-empty");
                let last_dto: AuditCheckpointDto = serde_json::from_value(last_val).unwrap();
                let orig_last = audit_checkpoint_dto_to_signed(&last_dto).unwrap();
                assert!(
                    orig_last.checkpoint_id >= 2,
                    "last checkpoint must have id >= 2 for non-zero prev_checkpoint_hash"
                );
                let mut seed_buf = SecretBuffer::zeroed(32, MemoryLockPolicy::BestEffort).unwrap();
                seed_buf.as_mut_slice().copy_from_slice(&AUDIT_SIGNING_SEED);
                let sk = Ed25519SigningKey::from_secret_buffer(seed_buf).unwrap();
                let resigned_last = sign_audit_checkpoint(
                    UnsignedAuditCheckpoint {
                        checkpoint_id: orig_last.checkpoint_id,
                        head_seq: orig_last.head_seq,
                        head_entry_hash: orig_last.head_entry_hash,
                        prev_checkpoint_hash: [0x99u8; 32],
                        captured_at_micros: orig_last.captured_at_micros,
                        signer_key_id: orig_last.signer_key_id,
                    },
                    &sk,
                )
                .unwrap();
                let resigned_json = signed_cp_to_json(&resigned_last);
                if let Some(arr) = b.get_mut("checkpoints").and_then(Value::as_array_mut)
                    && let Some(last) = arr.last_mut()
                {
                    *last = resigned_json.clone();
                }
                b["latest_checkpoint"] = resigned_json;
            }),
            "audit checkpoint transition",
            Some("failed cryptographic verification"),
        ),
    ];

    for (label, mutate, expected_reason, forbidden_reason) in attacks {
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
        h.clear_mutator();

        assert!(
            err.has_error_code(ERR_AUDIT_ROLLBACK_DETECTED),
            "attack `{label}` MUST fail closed with AUDIT_ROLLBACK_DETECTED, got {err:?}"
        );
        let err_msg = err.to_string();
        assert!(
            err_msg.contains(expected_reason),
            "attack `{label}` MUST trigger `{expected_reason}`, got `{err_msg}`"
        );
        if let Some(forbidden) = forbidden_reason {
            assert!(
                !err_msg.contains(forbidden),
                "attack `{label}` MUST NOT fail early on `{forbidden}`, got `{err_msg}`"
            );
        }
        assert_eq!(
            fs::read(&pin_path).unwrap(),
            orig_pin_bytes,
            "attack `{label}` MUST NOT overwrite local audit pin file"
        );
    }

    // T2-F18-06: Unix O_NOFOLLOW symlink trap on audit checkpoint pin file
    #[cfg(unix)]
    {
        let decoy = h.work_dir.path().join("decoy_audit_target.json");
        fs::write(&decoy, b"DO_NOT_FOLLOW_SYMLINK").unwrap();
        let sym_pin = h.work_dir.path().join("symlink_audit_pin.json");
        std::os::unix::fs::symlink(&decoy, &sym_pin).unwrap();

        h.advance_totp();
        let t = h.totp_code(&admin.totp_secret);
        let mut inp =
            ScriptedSecretInput::from_stdin_lines([admin.dev_passphrase.as_str(), t.as_str()]);
        let sym_err = h
            .run_cli_no_storage(
                &admin.config_dir,
                &[
                    "--json",
                    "admin",
                    "audit-checkpoint",
                    "pin",
                    "--pin-file",
                    sym_pin.to_str().unwrap(),
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap_err();
        assert!(
            !matches!(sym_err, CliError::Server { .. }),
            "symlink trap must fail locally before/without writing decoy, got {sym_err:?}"
        );
        assert_eq!(fs::read(&decoy).unwrap(), b"DO_NOT_FOLLOW_SYMLINK");
    }
}

// ============================================================================
// TIER 3 — MANDATORY ADVERSARIAL SCENARIOS (T3-01..06, T3-10)
// ============================================================================

#[tokio::test]
async fn t3_01_cli_blind_storage_stale_blob_replay_proxy() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t3_01", "dev_alice_t3_01", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "T3-01 Stale Blob WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();

    let enc = h
        .encrypt_doc(&alice, &ws_id, "/secret.txt", b"rev1-secret")
        .await
        .unwrap()
        .json();
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();
    let rev1_blob = enc["opaque_blob_id"].as_str().unwrap().to_owned();
    let rev1_path = ReplayMockDavState::blob_path(&ws_id, &rev1_blob);
    let rev1_bytes = h.dav.lock().blobs.get(&rev1_path).unwrap().bytes.clone();

    // Capture authentic rev 1 retrieve response before advancing to rev 2
    let captured_rev1: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_ref = Arc::clone(&captured_rev1);
    let res_clone = res_id.clone();
    h.set_mutator(move |method, path, body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_clone.as_str())
            && body["current_revision"].as_u64() == Some(1)
        {
            *cap_ref.lock().unwrap() = Some(body.clone());
        }
        body
    });
    let _ = h.open_doc(&alice, &ws_id, &res_id).await.unwrap();
    h.clear_mutator();
    let rev1_retrieve_json = captured_rev1.lock().unwrap().clone().unwrap();

    // Advance document to rev 2 and open so Alice pins rev 2
    let upd = h
        .update_doc(&alice, &ws_id, &res_id, b"rev2-secret")
        .await
        .unwrap()
        .json();
    let rev2_blob = upd["opaque_blob_id"].as_str().unwrap().to_owned();
    let rev2_path = ReplayMockDavState::blob_path(&ws_id, &rev2_blob);
    let opened2 = h.open_doc(&alice, &ws_id, &res_id).await.unwrap().json();
    assert_eq!(
        opened2["plaintext_sha256"].as_str().unwrap(),
        sha256_hex_lowercase(b"rev2-secret")
    );

    // Attack A: Blind-storage proxy serves rev 1 ciphertext under rev 2's URL!
    h.dav
        .lock()
        .replay_overrides
        .insert(rev2_path.clone(), rev1_bytes.clone());
    let err_a = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    h.dav.lock().replay_overrides.remove(&rev2_path);
    assert!(
        err_a.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "Attack A (rev1 ciphertext under rev2 URL) MUST fail with BLOB_ROLLBACK_DETECTED, got {err_a:?}"
    );

    // Attack B: Replayed rev 1 envelope + rev 1 blob against client pinned at rev 2!
    {
        let mut dav_st = h.dav.lock();
        let etag = dav_st.next_etag();
        dav_st.blobs.insert(
            rev1_path.clone(),
            StoredDavBlob {
                bytes: rev1_bytes,
                etag,
                last_modified: Utc::now().to_rfc2822(),
            },
        );
    }
    let res_clone2 = res_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_clone2.as_str())
        {
            for k in [
                "current_blob_id",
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
            ] {
                body[k] = rev1_retrieve_json[k].clone();
            }
            resign_capability_claim_in_retrieve_json(&mut body);
        }
        body
    });
    let err_b = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    h.clear_mutator();
    assert!(
        err_b.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "Attack B (replayed rev1 envelope+blob vs rev2 pin) MUST fail with BLOB_ROLLBACK_DETECTED, got {err_b:?}"
    );

    // Pin MUST stay at rev 2!
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let pin = ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin
        .resource_commitment_pin(&res_id)
        .unwrap()
        .clone();
    assert_eq!(pin.highest_revision, 2);
}

#[tokio::test]
async fn t3_02_cli_blind_storage_stale_manifest_replay_proxy() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t3_02", "dev_alice_t3_02", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "T3-02 Stale Manifest WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // rev 1 -> rev 2
    let _ = h
        .encrypt_doc(&alice, &ws_id, "/m1.txt", b"m1")
        .await
        .unwrap();
    let rev2_man_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let rev2_man_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &rev2_man_blob))
        .unwrap()
        .bytes
        .clone();

    // rev 2 -> rev 3 (pin Alice at rev 3)
    let _ = h
        .encrypt_doc(&alice, &ws_id, "/m2.txt", b"m2")
        .await
        .unwrap();
    let list3 = h.list_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(list3["manifest_revision"], 3);
    let rev3_man_blob = h.status_ws(&alice, &ws_id).await.unwrap().json()["manifest_blob_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let rev3_man_path = ReplayMockDavState::blob_path(&ws_id, &rev3_man_blob);
    let rev3_man_sha_hex =
        sha256_hex_lowercase(&h.dav.lock().blobs.get(&rev3_man_path).unwrap().bytes);

    // Blind-storage serves rev 2 manifest ciphertext under rev 3's URL -> MANIFEST_ROLLBACK_DETECTED
    h.dav
        .lock()
        .replay_overrides
        .insert(rev3_man_path.clone(), rev2_man_bytes);
    let err = h.list_ws(&alice, &ws_id).await.unwrap_err();
    h.dav.lock().replay_overrides.remove(&rev3_man_path);
    assert!(
        err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "stale manifest replay MUST fail with MANIFEST_ROLLBACK_DETECTED, got {err:?}"
    );

    // Post-attack pin MUST NOT regress (stays at rev 3 with rev 3 digest)!
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let manifest_pin = ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .unwrap()
        .security_pin
        .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
        .unwrap()
        .clone();
    assert_eq!(manifest_pin.highest_revision, 3);
    assert_eq!(manifest_pin.last_blob_sha256_hex, rev3_man_sha_hex);
}

#[tokio::test]
async fn t3_03_cli_single_step_fork_detection() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t3_03", "dev_alice_t3_03", true, true)
        .await;
    let bob = h
        .create_actor("bob_t3_03", "dev_bob_t3_03", false, true)
        .await;
    let ws_id = h.create_workspace(&alice, "T3-03 Fork WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // rev 1 -> rev 2 (capture H2) -> rev 3 (Alice pins rev 3, H3)
    let enc = h
        .encrypt_doc(&alice, &ws_id, "/fork.txt", b"rev1")
        .await
        .unwrap()
        .json();
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();
    let upd2 = h
        .update_doc(&alice, &ws_id, &res_id, b"rev2")
        .await
        .unwrap()
        .json();
    let rev2_blob = upd2["opaque_blob_id"].as_str().unwrap().to_owned();
    let rev2_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &rev2_blob))
        .unwrap()
        .bytes
        .clone();
    let h2: [u8; 32] = Sha256::digest(&rev2_bytes).into();

    let _ = h
        .update_doc(&alice, &ws_id, &res_id, b"rev3")
        .await
        .unwrap();
    let _ = h.open_doc(&alice, &ws_id, &res_id).await.unwrap(); // pins Alice at (rev=3, H3)

    // Forked writer (Bob, valid Editor with active device!) creates a forked rev 4 blob
    // claiming prev_blob_sha256 = H2 (forking from rev 2 instead of rev 3!)
    let forked_blob = OpaqueBlobName::random();
    let forked_bytes = b"FORKED-REV4-CIPHERTEXT".to_vec();
    let h4_prime: [u8; 32] = Sha256::digest(&forked_bytes).into();
    let forked_path = ReplayMockDavState::blob_path(&ws_id, forked_blob.as_str());
    {
        let mut dav_st = h.dav.lock();
        let etag = dav_st.next_etag();
        dav_st.blobs.insert(
            forked_path,
            StoredDavBlob {
                bytes: forked_bytes,
                etag,
                last_modified: Utc::now().to_rfc2822(),
            },
        );
    }

    let forked_signed = h.sign_commitment_with_actor(
        &bob,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            key_version: 3,
            revision: 4,
            blob_id: forked_blob.as_str().to_owned(),
            blob_sha256: h4_prime,
            prev_blob_sha256: h2, // FORK: points to H2 instead of H3!
            authority_seq: 2,
            signer_user_id: bob.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: bob.device_id.clone(),
        },
    );

    let res_clone = res_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_clone.as_str())
        {
            apply_signed_commitment_to_retrieve_json(&mut body, &forked_signed);
        }
        body
    });
    let err = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    h.clear_mutator();
    assert!(
        err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "single-step fork (rev=4, prev=H2 when pinned at rev=3, H3) MUST fail with BLOB_ROLLBACK_DETECTED, got {err:?}"
    );
}

#[tokio::test]
async fn t3_04_cli_colluding_server_viewer_commitment_forgery_rejected() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t3_04", "dev_alice_t3_04", true, true)
        .await;
    let viewer = h
        .create_actor("viewer_t3_04", "dev_viewer_t3_04", false, true)
        .await;
    let ws_id = h
        .create_workspace(&alice, "T3-04 Viewer Collusion WS")
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.add_member(&alice, &ws_id, &viewer, "viewer").await;

    let enc = h
        .encrypt_doc(&alice, &ws_id, "/doc.txt", b"honest-rev1")
        .await
        .unwrap()
        .json();
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();
    let rev1_blob = enc["opaque_blob_id"].as_str().unwrap().to_owned();
    let rev1_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &rev1_blob))
        .unwrap()
        .bytes
        .clone();
    let h1: [u8; 32] = Sha256::digest(&rev1_bytes).into();

    // Viewer signs a REAL Ed25519 commitment (valid signature, active roster, valid prev=H1)
    let forged_blob = OpaqueBlobName::random();
    let forged_bytes = b"VIEWER-FORGED-BLOB".to_vec();
    let h2_forged: [u8; 32] = Sha256::digest(&forged_bytes).into();
    {
        let mut dav_st = h.dav.lock();
        let etag = dav_st.next_etag();
        dav_st.blobs.insert(
            ReplayMockDavState::blob_path(&ws_id, forked_blob_id(&forged_blob)),
            StoredDavBlob {
                bytes: forged_bytes,
                etag,
                last_modified: Utc::now().to_rfc2822(),
            },
        );
    }

    let viewer_signed = h.sign_commitment_with_actor(
        &viewer,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            key_version: 1,
            revision: 2,
            blob_id: forged_blob.as_str().to_owned(),
            blob_sha256: h2_forged,
            prev_blob_sha256: h1,
            authority_seq: 2,
            signer_user_id: viewer.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: viewer.device_id.clone(),
        },
    );

    let res_clone = res_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_clone.as_str())
        {
            apply_signed_commitment_to_retrieve_json(&mut body, &viewer_signed);
        }
        body
    });
    let err = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    h.clear_mutator();
    assert!(
        err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "colluding server + Viewer-signed commitment MUST be rejected with BLOB_ROLLBACK_DETECTED, got {err:?}"
    );
}

fn forked_blob_id(blob: &OpaqueBlobName) -> &str {
    blob.as_str()
}

#[tokio::test]
async fn t3_05_cli_colluding_server_editor_manifest_kv_bump_forgery_rejected() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t3_05", "dev_alice_t3_05", true, true)
        .await;
    let editor = h
        .create_actor("editor_t3_05", "dev_editor_t3_05", false, true)
        .await;
    let ws_id = h.create_workspace(&alice, "T3-05 Editor KV Bump WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    h.add_member(&alice, &ws_id, &editor, "editor").await;

    // Pin Alice at manifest (rev=1, kv=1)
    let _ = h.list_ws(&alice, &ws_id).await.unwrap();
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
    let h1: [u8; 32] = Sha256::digest(&man_v1_bytes).into();

    // Colluding server + Editor forge a manifest commitment bumping key_version 1 -> 2 (rev 1 -> 2)
    // using distinct forged ciphertext bytes (`blob_sha256 != prev_blob_sha256`).
    let forged_blob = OpaqueBlobName::random();
    let mut forged_bytes = man_v1_bytes.clone();
    forged_bytes.push(0x5a);
    let h2_forged: [u8; 32] = Sha256::digest(&forged_bytes).into();
    assert_ne!(h2_forged, h1);
    {
        let mut dav_st = h.dav.lock();
        let etag = dav_st.next_etag();
        dav_st.blobs.insert(
            ReplayMockDavState::blob_path(&ws_id, forged_blob.as_str()),
            StoredDavBlob {
                bytes: forged_bytes.clone(),
                etag,
                last_modified: Utc::now().to_rfc2822(),
            },
        );
    }

    let editor_signed = h.sign_commitment_with_actor(
        &editor,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            key_version: 2, // KV bump 1 -> 2 by Editor (forbidden: requires Owner/Admin!)
            revision: 2,
            blob_id: forged_blob.as_str().to_owned(),
            blob_sha256: h2_forged,
            prev_blob_sha256: h1,
            authority_seq: 2,
            signer_user_id: editor.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: editor.device_id.clone(),
        },
    );

    let (api, store, sess, _reg) = h.authed_api_for(&alice).await;
    let authority = fetch_and_verify_workspace_authority(&api, &sess, &ws_core, None)
        .await
        .unwrap();
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let dev_id = DeviceId::new(&alice.device_id).unwrap();
    let base_ret = ephemeral_retrieve_verified(
        &api,
        &store,
        &sess,
        None,
        &ws_core,
        &man_res,
        &dev_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    let build_forged_ret = |signed: &SignedBlobFreshnessCommitment| {
        let mut ret = base_ret.clone();
        let dto = BlobFreshnessCommitmentInputDto::from_signed(signed, None);
        ret.current_blob_id = signed.blob_id.clone();
        ret.current_key_version = signed.key_version;
        ret.current_revision = Some(signed.revision);
        ret.current_blob_sha256_hex = Some(dto.blob_ciphertext_sha256_hex.clone());
        ret.prev_blob_sha256_hex = Some(hex::encode(signed.prev_blob_sha256));
        ret.commitment_signature_algorithm = Some(dto.commitment_signature_algorithm.clone());
        ret.commitment_authority_seq = Some(dto.commitment_authority_seq);
        ret.commitment_signer_user_id = Some(signed.signer_user_id.clone());
        ret.commitment_signer_root_generation = Some(dto.commitment_signer_root_generation);
        ret.commitment_signer_roster_seq = Some(dto.commitment_signer_roster_seq);
        ret.commitment_signer_device_id = Some(signed.signer_device_id.clone());
        ret.commitment_signature_b64 = Some(dto.commitment_signature_b64.clone());
        ret.commitment_pq_signature_b64 = dto.commitment_pq_signature_b64.clone();
        ret.capability_claim.claims.current_blob_id = Some(signed.blob_id.clone());
        ret.capability_claim.claims.current_blob_sha256_hex = Some(dto.blob_ciphertext_sha256_hex);
        ret.capability_claim.claims.current_revision = Some(signed.revision);
        ret.capability_claim.claims.key_version = signed.key_version;
        let kp_cap = Ed25519KeyPair::from_seed_unchecked(&CAP_SIGNING_SEED).unwrap();
        let claim_bytes = ret
            .capability_claim
            .claims
            .canonical_signing_bytes()
            .unwrap();
        ret.capability_claim.signature_b64 =
            BASE64_STANDARD.encode(kp_cap.sign(&claim_bytes).as_ref());
        ret
    };
    let forged_ret = build_forged_ret(&editor_signed);

    let ed_roster = api
        .get_historical_signer_roster(
            &sess.access_token,
            &ws_core,
            &UserId::new(&editor.user_id).unwrap(),
            None,
            None,
        )
        .await
        .unwrap();
    let ed_stmts: Vec<_> = ed_roster
        .statements
        .iter()
        .map(|s| s.to_statement().unwrap())
        .collect();
    let local_pin = ResourceCommitmentPinV2 {
        highest_revision: 1,
        last_blob_sha256_hex: hex::encode(h1),
        last_commitment_authority_seq: Some(1),
        last_key_version: Some(1),
    };

    // (a) Automatic manifest key-version bump detection (`require_owner_or_admin_for_manifest_kv_bump = false`):
    // exercises `commitment.rs:635-641` (`prev_manifest_kv.is_some_and(|kv| current_key_version > kv)`).
    let auto_err = verify_fetched_blob_commitment_sync(
        &ws_core,
        &man_res,
        &forged_bytes,
        forged_blob.as_str(),
        forged_blob.as_str(),
        &forged_ret,
        Some(&local_pin),
        Some(1),
        Some(&authority),
        Some(&ed_stmts),
        None,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        auto_err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED)
            || auto_err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "Editor manifest KV bump with automatic detection (flag=false) MUST be rejected, got {auto_err:?}"
    );
    assert!(
        auto_err.to_string().contains("manifest key-version bump"),
        "expected manifest key-version bump error reason, got `{auto_err}`"
    );

    // (b) Explicit flag (`require_owner_or_admin_for_manifest_kv_bump = true`) also rejects:
    let sync_err = verify_fetched_blob_commitment_sync(
        &ws_core,
        &man_res,
        &forged_bytes,
        forged_blob.as_str(),
        forged_blob.as_str(),
        &forged_ret,
        Some(&local_pin),
        Some(1),
        Some(&authority),
        Some(&ed_stmts),
        None,
        true,
        false,
    )
    .unwrap_err();
    assert!(
        sync_err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED)
            || sync_err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED),
        "Editor manifest KV bump MUST be rejected with BLOB/MANIFEST_ROLLBACK_DETECTED, got {sync_err:?}"
    );

    // (c) Positive control: a same-`key_version` (`kv = 1`, `rev = 2`) manifest update signed by
    // `Editor` MUST pass with `require_owner_or_admin_for_manifest_kv_bump = false`!
    let same_kv_blob = OpaqueBlobName::random();
    let mut same_kv_bytes = man_v1_bytes;
    same_kv_bytes.push(0x3c);
    let h2_same_kv: [u8; 32] = Sha256::digest(&same_kv_bytes).into();
    assert_ne!(h2_same_kv, h1);
    let editor_same_kv = h.sign_commitment_with_actor(
        &editor,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            key_version: 1,
            revision: 2,
            blob_id: same_kv_blob.as_str().to_owned(),
            blob_sha256: h2_same_kv,
            prev_blob_sha256: h1,
            authority_seq: 2,
            signer_user_id: editor.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: editor.device_id.clone(),
        },
    );
    let same_kv_ret = build_forged_ret(&editor_same_kv);
    let ok_verified = verify_fetched_blob_commitment_sync(
        &ws_core,
        &man_res,
        &same_kv_bytes,
        same_kv_blob.as_str(),
        same_kv_blob.as_str(),
        &same_kv_ret,
        Some(&local_pin),
        Some(1),
        Some(&authority),
        Some(&ed_stmts),
        None,
        false,
        false,
    )
    .expect("same-key_version manifest update signed by Editor MUST pass");
    assert_eq!(ok_verified.expected_server_revision, Some(2));
    assert_eq!(
        ok_verified
            .verified_commitment_pin
            .as_ref()
            .unwrap()
            .highest_revision,
        2
    );
}

#[tokio::test]
async fn t3_06_cli_offboarded_revoked_writer_read_continuity_and_pre_revoked_rejection() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t3_06", "dev_alice_t3_06", true, true)
        .await;
    let bob = h
        .create_actor("bob_t3_06", "dev_bob_t3_06", false, true)
        .await;
    let charlie = h
        .create_actor("charlie_t3_06", "dev_charlie_t3_06", false, true)
        .await;

    let ws_id = h
        .create_workspace(&alice, "T3-06 Offboarded Writer WS")
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    // Bob (Editor, dev_bob_t3_06 active at roster_seq = 1) creates & updates doc (rev 2)
    let enc = h
        .encrypt_doc(&bob, &ws_id, "/bob_doc.txt", b"bob-rev1")
        .await
        .unwrap()
        .json();
    let res_id = enc["resource_id"].as_str().unwrap().to_owned();
    let bob_v2_plain = b"bob-rev2-before-offboarding";
    let upd = h
        .update_doc(&bob, &ws_id, &res_id, bob_v2_plain)
        .await
        .unwrap()
        .json();
    let rev2_blob = upd["opaque_blob_id"].as_str().unwrap().to_owned();
    let rev2_bytes = h
        .dav
        .lock()
        .blobs
        .get(&ReplayMockDavState::blob_path(&ws_id, &rev2_blob))
        .unwrap()
        .bytes
        .clone();

    // Bob revokes dev_bob_t3_06 (roster_seq = 2, tombstoned!)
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

    // Owner removes Bob from workspace & rotates WKEK, then adds Charlie as Viewer
    let _ = h
        .rotate_wkek(&alice, &ws_id, Some(&bob.user_id))
        .await
        .unwrap();
    h.add_member(&alice, &ws_id, &charlie, "viewer").await;

    // Positive: Both Alice and newly-added Charlie (Viewer) open Bob's document cleanly via `/historical-signers/{bob}/roster`!
    h.counters.reset();
    let alice_open = h.open_doc(&alice, &ws_id, &res_id).await.unwrap().json();
    assert_eq!(
        alice_open["plaintext_sha256"].as_str().unwrap(),
        sha256_hex_lowercase(bob_v2_plain)
    );
    let charlie_open = h.open_doc(&charlie, &ws_id, &res_id).await.unwrap().json();
    assert_eq!(
        charlie_open["plaintext_sha256"].as_str().unwrap(),
        sha256_hex_lowercase(bob_v2_plain)
    );
    assert!(
        h.counters.get_historical_signers.load(Ordering::SeqCst) >= 1,
        "expected /historical-signers/{{uid}}/roster fetch for offboarded writer"
    );

    // Negative sibling: Device revoked BEFORE commitment_signer_roster_seq (roster_seq = 2) -> BLOB_ROLLBACK_DETECTED!
    let h2: [u8; 32] = Sha256::digest(&rev2_bytes).into();
    let post_revoked_blob = OpaqueBlobName::random();
    let post_revoked_bytes = b"SIGNED-BY-REVOKED-DEVICE".to_vec();
    let h3: [u8; 32] = Sha256::digest(&post_revoked_bytes).into();
    {
        let mut dav_st = h.dav.lock();
        let etag = dav_st.next_etag();
        dav_st.blobs.insert(
            ReplayMockDavState::blob_path(&ws_id, post_revoked_blob.as_str()),
            StoredDavBlob {
                bytes: post_revoked_bytes,
                etag,
                last_modified: Utc::now().to_rfc2822(),
            },
        );
    }
    let bad_revoked_sig = h.sign_commitment_with_actor(
        &bob,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            key_version: 2,
            revision: 3,
            blob_id: post_revoked_blob.as_str().to_owned(),
            blob_sha256: h3,
            prev_blob_sha256: h2,
            authority_seq: 2,
            signer_user_id: bob.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 2, // dev_bob_t3_06 was ALREADY REVOKED at roster_seq = 2!
            signer_device_id: bob.device_id.clone(),
        },
    );

    let res_clone = res_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && body["resource_id"].as_str() == Some(res_clone.as_str())
        {
            apply_signed_commitment_to_retrieve_json(&mut body, &bad_revoked_sig);
        }
        body
    });
    let neg_err = h.open_doc(&alice, &ws_id, &res_id).await.unwrap_err();
    h.clear_mutator();
    assert!(
        neg_err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
        "commitment signed at roster_seq where device was already revoked MUST fail with BLOB_ROLLBACK_DETECTED, got {neg_err:?}"
    );
    let _ = ws_core;
}

#[tokio::test]
async fn t3_10_cli_pre_adr005_rev_gt_1_legacy_manifest_open_backfill_and_repeat_rejected() {
    let h = S4Harness::start(100).await;
    let alice = h
        .create_actor("alice_t3_10", "dev_alice_t3_10", true, false)
        .await;

    // 1. Create legacy unsigned workspace -> uncommitted manifest at rev 1
    h.advance_totp();
    let c = h.totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([c.as_str(), alice.dev_passphrase.as_str()]);
    let ws_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "T3-10 Legacy Rev7 WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

    // Assign Owner role & encrypt 6 docs -> uncommitted manifest reaches rev 7 (current_blob_sha256 = NULL)
    {
        let (api, _store, sess, _reg) = h.authed_api_for(&alice).await;
        let _ = api
            .assign_workspace_role(
                &sess.access_token,
                sess.step_up_token.as_ref(),
                &ws_core,
                &UserId::new(&alice.user_id).unwrap(),
                "owner",
            )
            .await;
    }
    for idx in 1..=6u64 {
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
        assert_eq!(enc["manifest_revision"], idx + 1);
    }

    let raw_pre = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert!(raw_pre.current_blob_sha256.is_none());

    // Upgrade Alice's identity & publish WorkspaceAuthorityStatement[1] (genesis_wk_version = 2)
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

    {
        let (api, store, sess, reg) = h.authed_api_for(&alice).await;
        let alice_uid = UserId::new(&alice.user_id).unwrap();
        let root_ks =
            EncryptedAccountRootKeystore::load(&store.root_keystore_path(&alice_uid)).unwrap();
        let rpk = root_ks.root_verifying_key().unwrap();
        let auth1 = root_ks
            .with_unlocked_signing_key(
                &SecretText::new(&alice.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |sk| {
                    sign_workspace_authority_statement(
                        UnsignedWorkspaceAuthorityStatement {
                            workspace_id: ws_id.clone(),
                            authority_seq: 1,
                            genesis_wk_version: 2,
                            prev_hash: [0u8; 32],
                            issued_at: h.clock.now().timestamp(),
                            members: vec![WorkspaceAuthorityMember {
                                user_id: alice.user_id.clone(),
                                role: WorkspaceAuthorityRole::Owner,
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
        api.append_workspace_authority(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &ws_core,
            &WorkspaceAuthorityStatementInputDto::from_statement(&auth1),
        )
        .await
        .unwrap();
    }

    // 2. Open rev=7 uncommitted manifest cleanly!
    let list_rev7 = h.list_ws(&alice, &ws_id).await.unwrap().json();
    assert_eq!(list_rev7["manifest_revision"], 7);

    // 3. Backfill rev=7 -> rev=8 via rotate-wkek (prev_blob_sha256 = [0u8; 32])
    let rot_rev8 = h.rotate_wkek(&alice, &ws_id, None).await.unwrap().json();
    assert_eq!(rot_rev8["manifest_revision"], 8);
    let rec_rev8 = h
        .state
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec_rev8.current_revision, 8);
    assert_eq!(rec_rev8.prev_blob_sha256, Some([0u8; 32]));
    let rev8_blob_id = rec_rev8.current_blob_id.clone();

    // 4. Repeat backfill attempt (`expected_revision = None`, `expected_blob_sha256_hex = None`, `prev = [0; 32]`) -> 409!
    let (api, _store, sess, _reg) = h.authed_api_for(&alice).await;
    let repeat_blob = OpaqueBlobName::random();
    let repeat_signed = h.sign_commitment_with_actor(
        &alice,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            key_version: 2,
            revision: 9,
            blob_id: repeat_blob.as_str().to_owned(),
            blob_sha256: [0x99u8; 32],
            prev_blob_sha256: [0u8; 32],
            authority_seq: 1,
            signer_user_id: alice.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: alice.device_id.clone(),
        },
    );
    let repeat_req =
        CommitResourceBlobRequestDto::signed(rev8_blob_id.as_str(), 2, None, None, &repeat_signed);
    let repeat_err = api
        .commit_resource_blob(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &ws_core,
            &man_res,
            &repeat_req,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(repeat_err, CliError::Server { status: 409, .. })
            || repeat_err.has_error_code(ERR_COMMITMENT_CONFLICT),
        "repeat backfill on already-committed row MUST be rejected with 409, got {repeat_err:?}"
    );
}

// ============================================================================
// TIER 4 — REAL-WORLD FULL-LIFECYCLE SCENARIOS (T4-01, T4-04)
// ============================================================================

#[tokio::test]
async fn t4_01_cli_multi_user_collaborative_lifecycle_wkek_rotation_and_audit_verify() {
    let h = S4Harness::start(2).await;
    let owner = h
        .create_actor("owner_t4_01", "dev_owner_t4_01", true, true)
        .await;
    let bob = h
        .create_actor("bob_t4_01", "dev_bob_t4_01", false, true)
        .await;
    let charlie = h
        .create_actor("charlie_t4_01", "dev_charlie_t4_01", false, true)
        .await;

    let ws_id = h.create_workspace(&owner, "T4-01 Collaborative WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    h.add_member(&owner, &ws_id, &bob, "editor").await;
    h.add_member(&owner, &ws_id, &charlie, "viewer").await;

    // Owner creates doc -> Bob edits -> Charlie reads -> Owner rotates WKEK -> Bob & Charlie read
    let doc_id = h
        .encrypt_doc(&owner, &ws_id, "/plan.md", b"# Plan v1")
        .await
        .unwrap()
        .json()["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bob_v2 = b"# Plan v2 edited by Bob";
    let _ = h.update_doc(&bob, &ws_id, &doc_id, bob_v2).await.unwrap();
    assert_eq!(
        h.open_doc(&charlie, &ws_id, &doc_id).await.unwrap().json()["plaintext_sha256"]
            .as_str()
            .unwrap(),
        sha256_hex_lowercase(bob_v2)
    );

    // Owner rotates WKEK (v1 -> v2) and rotates all documents
    let rot = h.rotate_wkek(&owner, &ws_id, None).await.unwrap().json();
    assert_eq!(rot["new_wk_version"], 2);
    let _ = h.rotate_all(&owner, &ws_id).await.unwrap();
    assert_eq!(
        h.open_doc(&charlie, &ws_id, &doc_id).await.unwrap().json()["plaintext_sha256"]
            .as_str()
            .unwrap(),
        sha256_hex_lowercase(bob_v2)
    );

    // Admin pins and verifies audit checkpoints end-to-end
    h.advance_totp();
    let t1 = h.totp_code(&owner.totp_secret);
    let mut in1 =
        ScriptedSecretInput::from_stdin_lines([owner.dev_passphrase.as_str(), t1.as_str()]);
    let pin_out = h
        .run_cli_no_storage(
            &owner.config_dir,
            &[
                "--json",
                "admin",
                "audit-checkpoint",
                "pin",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in1,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(pin_out["status"], "pinned");

    let final_plain = b"# Plan v3 final";
    let _ = h
        .update_doc(&owner, &ws_id, &doc_id, final_plain)
        .await
        .unwrap();

    h.advance_totp();
    let t2 = h.totp_code(&owner.totp_secret);
    let mut in2 =
        ScriptedSecretInput::from_stdin_lines([owner.dev_passphrase.as_str(), t2.as_str()]);
    let ver_out = h
        .run_cli_no_storage(
            &owner.config_dir,
            &[
                "--json",
                "admin",
                "audit-checkpoint",
                "verify",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in2,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(ver_out["status"], "verified");

    // Verify 0 If-Match PUTs across the entire multi-user lifecycle + monotonic pins
    let dav_st = h.dav.lock();
    assert_eq!(dav_st.if_match_put_count(), 0);
    assert_eq!(dav_st.if_none_match_star_put_count(), dav_st.puts.len());

    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(owner.config_dir.clone()));
    let state = ws_store.load_optional_v2(&ws_core).unwrap().unwrap();
    assert!(
        state
            .security_pin
            .resource_commitment_pin(&doc_id)
            .unwrap()
            .highest_revision
            >= 3
    );
}

#[tokio::test]
async fn t4_04_cli_zero_downtime_require_blob_commitments_rollout() {
    // Phase 1: Start with VEIL_REQUIRE_BLOB_COMMITMENTS=false
    let h = S4Harness::start_with_require_commitments(100, false).await;
    let alice = h
        .create_actor("alice_t4_04", "dev_alice_t4_04", true, true)
        .await;
    let ws_id = h.create_workspace(&alice, "T4-04 Rollout WS").await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();

    // Story 4 CLI encrypts & updates seamlessly while flag = false
    let enc1 = h
        .encrypt_doc(&alice, &ws_id, "/rollout_1.txt", b"pre-flip-v1")
        .await
        .unwrap()
        .json();
    let doc1_id = enc1["resource_id"].as_str().unwrap().to_owned();

    // Phase 2: Hot-swap server with VEIL_REQUIRE_BLOB_COMMITMENTS=true on the exact same stores!
    let strict_server_url = h.hot_swap_require_blob_commitments(100, true).await;

    // Direct uncommitted create MUST now fail closed with 409 BLOB_COMMITMENT_REQUIRED!
    let (api, _store, sess, _reg) = h.authed_api_for(&alice).await;
    let strict_api = VeilApiClient::new(&strict_server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let _ = strict_api; // Use proxied authed `api` which already points at `strict_server_url`!
    let uncomm_res = ResourceId::new("res_t4_04_uncommitted_probe").unwrap();
    let alice_dev_id = DeviceId::new(&alice.device_id).unwrap();
    let dummy_wrapped_dek = WorkspaceWrappedDekInputDto {
        wrapped_dek_id: None,
        key_version: 1,
        wk_version: 1,
        wrap_algorithm: "aes-256-gcm".to_owned(),
        payload_cipher_suite: "aes-256-gcm".to_owned(),
        nonce_b64: BASE64_STANDARD.encode([0x11u8; 12]),
        wrapped_dek_ciphertext_b64: BASE64_STANDARD.encode([0x22u8; 32]),
        integrity_tag_b64: BASE64_STANDARD.encode([0x33u8; 16]),
        aad_context_b64: BASE64_STANDARD.encode(b"aad-probe"),
    };
    let uncomm_err = api
        .create_workspace_wrapped_resource(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &ws_core,
            &uncomm_res,
            OpaqueBlobName::random().as_str(),
            1,
            &[],
            &alice_dev_id,
            &dummy_wrapped_dek,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(uncomm_err, CliError::Server { status: 409, .. })
            && uncomm_err.has_error_code(ERR_BLOB_COMMITMENT_REQUIRED),
        "uncommitted create under VEIL_REQUIRE_BLOB_COMMITMENTS=true MUST return 409 BLOB_COMMITMENT_REQUIRED, got {uncomm_err:?}"
    );

    // Phase 3: Story 4 CLI continues encrypting, updating, rotating, and opening seamlessly!
    let enc2 = h
        .encrypt_doc(&alice, &ws_id, "/rollout_2.txt", b"post-flip-v1")
        .await
        .unwrap()
        .json();
    let doc2_id = enc2["resource_id"].as_str().unwrap().to_owned();
    let _ = h
        .update_doc(&alice, &ws_id, &doc1_id, b"post-flip-doc1-v2")
        .await
        .unwrap();
    let _ = h.rotate_wkek(&alice, &ws_id, None).await.unwrap();
    assert_eq!(
        h.open_doc(&alice, &ws_id, &doc1_id).await.unwrap().json()["plaintext_sha256"]
            .as_str()
            .unwrap(),
        sha256_hex_lowercase(b"post-flip-doc1-v2")
    );
    assert_eq!(
        h.open_doc(&alice, &ws_id, &doc2_id).await.unwrap().json()["plaintext_sha256"]
            .as_str()
            .unwrap(),
        sha256_hex_lowercase(b"post-flip-v1")
    );
    assert_eq!(h.dav.lock().if_match_put_count(), 0);
}
