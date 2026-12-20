//! Per-request Ed25519 Device Proof-of-Possession (`DPoP`) middleware, replay
//! nonce cache (`DpopNonceStore`), duplicate-header enforcement, and Phase 2
//! one-way downgrade ratchet (ADR-005 §3.3.1–3.3.3, §4.1–4.2).

use core::cmp::Reverse;
use core::fmt;
use std::collections::{BinaryHeap, HashMap};
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, Method, Uri, header};
use axum::middleware::Next;
use axum::response::Response;
use chrono::{DateTime, TimeDelta, Utc};
use uuid::Uuid;
use veil_core::crypto::{Ed25519VerifyingKey, sha256_digest};
use veil_core::dpop::{
    build_http_dpop_transcript, canonicalize_dpop_path_and_query, parse_dpop_proof_header,
};
use veil_core::{DeviceId, UserId};

use crate::auth::{AccountRole, SessionClaims};
use crate::error::ServerError;
use crate::http::{AppState, STEP_UP_HEADER, trim_http_ows};
use crate::keys::{DeviceKeyStatus, DevicePublicKeyRecord};

pub use veil_core::dpop::{DEVICE_ID_HEADER, DPOP_HEADER};

/// Default bounded global capacity of [`InMemoryDpopNonceStore`] before failing closed.
pub const DEFAULT_MAX_DPOP_NONCES: usize = 65_536;

/// Default bounded per-device capacity of [`InMemoryDpopNonceStore`] so a single abusive
/// device/account cannot globally exhaust the in-memory replay cache for other tenants.
pub const DEFAULT_MAX_DPOP_NONCES_PER_DEVICE: usize = 4_096;

/// Maximum buffered request body size read by [`require_device_pop`] (matches Axum's 2 MiB default).
pub const DEFAULT_DPOP_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Optional per-route request body cap honored by [`require_device_pop`].
///
/// Always clamped to [`DEFAULT_DPOP_MAX_BODY_BYTES`] so route overrides can only
/// tighten the `DPoP` body-buffering limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpopMaxBodyBytes(pub usize);

/// Verified device proof-of-possession context injected into request extensions
/// by [`require_device_pop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDevicePop {
    /// Active, user-owned [`DevicePublicKeyRecord`] whose Ed25519 `DPoP` key signed this request.
    pub device: DevicePublicKeyRecord,
    /// Verified canonical Unix timestamp (`ts_unix_secs`) carried by `X-Veil-DPoP`.
    pub timestamp_secs: i64,
}

/// Multi-replica single-use replay cache storing `(device_id, SHA-256(nonce))`
/// strictly AFTER `Ed25519VerifyingKey::verify_strict` succeeds (ADR-005 §3.3.2, §4.1).
#[async_trait]
pub trait DpopNonceStore: Send + Sync + fmt::Debug {
    /// Atomically checks whether `(device_id, nonce_hash)` is unexpired and records it
    /// until `expires_at`.
    ///
    /// Returns [`ServerError::DpopReplayDetected`] if an unexpired entry already exists.
    async fn check_and_insert_nonce(
        &self,
        device_id: &DeviceId,
        nonce_hash: [u8; 32],
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError>;
}

type NonceExpiryEntry = (DateTime<Utc>, String, [u8; 32]);

#[derive(Debug, Default)]
struct InMemoryNonceState {
    entries: HashMap<(String, [u8; 32]), DateTime<Utc>>,
    per_device_counts: HashMap<String, usize>,
    expirations: BinaryHeap<Reverse<NonceExpiryEntry>>,
}

/// Bounded, fail-closed in-memory [`DpopNonceStore`] with exact parity to `PostgresDpopNonceStore`.
///
/// Never evicts unexpired nonces: if either the per-device or global capacity is reached
/// after pruning expired entries, it fails closed with HTTP `429 DPOP_NONCE_STORE_SATURATED`.
#[derive(Debug)]
pub struct InMemoryDpopNonceStore {
    max_entries: usize,
    max_entries_per_device: usize,
    inner: Mutex<InMemoryNonceState>,
}

impl Default for InMemoryDpopNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryDpopNonceStore {
    /// Creates an in-memory nonce store with [`DEFAULT_MAX_DPOP_NONCES`] global capacity
    /// and [`DEFAULT_MAX_DPOP_NONCES_PER_DEVICE`] per-device capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_DPOP_NONCES, DEFAULT_MAX_DPOP_NONCES_PER_DEVICE)
    }

    /// Creates an in-memory nonce store with an explicit bounded global capacity (`>= 1`)
    /// and a per-device cap bounded by `min(max_entries, DEFAULT_MAX_DPOP_NONCES_PER_DEVICE)`.
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        let clamped_global = max_entries.max(1);
        let per_device = clamped_global.clamp(1, DEFAULT_MAX_DPOP_NONCES_PER_DEVICE);
        Self::with_limits(clamped_global, per_device)
    }

    /// Creates an in-memory nonce store with explicit global and per-device caps (each `>= 1`).
    #[must_use]
    pub fn with_limits(max_entries: usize, max_entries_per_device: usize) -> Self {
        let clamped_global = max_entries.max(1);
        let clamped_per_device = max_entries_per_device.clamp(1, clamped_global);
        Self {
            max_entries: clamped_global,
            max_entries_per_device: clamped_per_device,
            inner: Mutex::new(InMemoryNonceState::default()),
        }
    }

    /// Returns the number of currently tracked entries (including any not yet pruned).
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` if no nonces are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn decrement_device_count(state: &mut InMemoryNonceState, dev: &str) {
        if let Some(count) = state.per_device_counts.get_mut(dev) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_device_counts.remove(dev);
            }
        }
    }

    fn prune_expired(state: &mut InMemoryNonceState, now: DateTime<Utc>) {
        while let Some(Reverse((exp, _, _))) = state.expirations.peek() {
            if *exp > now {
                break;
            }
            if let Some(Reverse((popped_exp, dev, hash))) = state.expirations.pop() {
                let key = (dev, hash);
                if state.entries.get(&key) == Some(&popped_exp) {
                    state.entries.remove(&key);
                    Self::decrement_device_count(state, &key.0);
                }
            }
        }
    }
}

#[async_trait]
impl DpopNonceStore for InMemoryDpopNonceStore {
    async fn check_and_insert_nonce(
        &self,
        device_id: &DeviceId,
        nonce_hash: [u8; 32],
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Self::prune_expired(&mut guard, now);

        let key = (device_id.as_str().to_owned(), nonce_hash);
        if let Some(&existing_exp) = guard.entries.get(&key) {
            if existing_exp > now {
                return Err(ServerError::DpopReplayDetected);
            }
            guard.entries.remove(&key);
            Self::decrement_device_count(&mut guard, &key.0);
        }

        let device_count = guard
            .per_device_counts
            .get(device_id.as_str())
            .copied()
            .unwrap_or(0);
        if device_count >= self.max_entries_per_device {
            let earliest_device_exp = guard
                .entries
                .iter()
                .filter(|((dev, _), _)| dev == device_id.as_str())
                .map(|(_, exp)| *exp)
                .min();
            let retry_after_secs = earliest_device_exp.map_or(1, |exp| {
                let secs = (exp - now).num_seconds();
                u64::try_from(secs.max(1)).unwrap_or(1)
            });
            return Err(ServerError::TooManyRequests {
                code: "DPOP_NONCE_STORE_SATURATED",
                message: "DPoP replay cache per-device capacity saturated; retry shortly"
                    .to_owned(),
                retry_after_secs,
            });
        }

        if guard.entries.len() >= self.max_entries {
            let retry_after_secs = guard.expirations.peek().map_or(1, |Reverse((exp, _, _))| {
                let secs = (*exp - now).num_seconds();
                u64::try_from(secs.max(1)).unwrap_or(1)
            });
            return Err(ServerError::TooManyRequests {
                code: "DPOP_NONCE_STORE_SATURATED",
                message: "DPoP replay cache capacity saturated; retry shortly".to_owned(),
                retry_after_secs,
            });
        }

        guard.entries.insert(key.clone(), expires_at);
        *guard.per_device_counts.entry(key.0.clone()).or_insert(0) += 1;
        guard.expirations.push(Reverse((expires_at, key.0, key.1)));
        Ok(())
    }
}

/// Rejects any HTTP request containing duplicate `Authorization`, `X-Veil-Step-Up`,
/// `X-Veil-Device-Id`, or `X-Veil-DPoP` headers fail-closed with `401 DPOP_PROOF_INVALID`
/// (ADR-005 §3.3.1).
pub fn ensure_unique_auth_and_dpop_headers(headers: &HeaderMap) -> Result<(), ServerError> {
    let step_up_name = HeaderName::from_static(STEP_UP_HEADER);
    let device_id_name = HeaderName::from_static(DEVICE_ID_HEADER);
    let dpop_name = HeaderName::from_static(DPOP_HEADER);

    for (name, label) in [
        (&header::AUTHORIZATION, "Authorization"),
        (&step_up_name, "X-Veil-Step-Up"),
        (&device_id_name, "X-Veil-Device-Id"),
        (&dpop_name, "X-Veil-DPoP"),
    ] {
        if headers.get_all(name).iter().count() > 1 {
            return Err(ServerError::DpopProofInvalid(format!(
                "duplicate `{label}` header is forbidden"
            )));
        }
    }
    Ok(())
}

/// Extracts the exact OWS-trimmed raw Bearer access token bytes from `Authorization`.
pub(crate) fn extract_trimmed_bearer_bytes(headers: &HeaderMap) -> Result<&[u8], ServerError> {
    ensure_unique_auth_and_dpop_headers(headers)?;
    let raw = headers
        .get(header::AUTHORIZATION)
        .ok_or(ServerError::SessionInvalid)?
        .as_bytes();
    let trimmed = trim_http_ows(raw);
    let rest = trimmed
        .strip_prefix(b"Bearer ")
        .or_else(|| trimmed.strip_prefix(b"bearer "))
        .ok_or(ServerError::SessionInvalid)?;
    let token = trim_http_ows(rest);
    if token.is_empty() {
        return Err(ServerError::SessionInvalid);
    }
    Ok(token)
}

/// Extracts the exact OWS-trimmed raw `X-Veil-Step-Up` token bytes, or `b""` when absent.
pub(crate) fn extract_optional_trimmed_step_up_bytes(
    headers: &HeaderMap,
) -> Result<&[u8], ServerError> {
    ensure_unique_auth_and_dpop_headers(headers)?;
    let header_name = HeaderName::from_static(STEP_UP_HEADER);
    let Some(val) = headers.get(&header_name) else {
        return Ok(b"");
    };
    Ok(trim_http_ows(val.as_bytes()))
}

fn extract_trimmed_header_str<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, ServerError> {
    let header_name = HeaderName::from_static(name);
    let Some(val) = headers.get(&header_name) else {
        return Ok(None);
    };
    let trimmed = trim_http_ows(val.as_bytes());
    let as_str = std::str::from_utf8(trimmed).map_err(|_| {
        ServerError::DpopProofInvalid(format!("header `{name}` is not valid UTF-8"))
    })?;
    if as_str.is_empty() {
        return Err(ServerError::DpopProofInvalid(format!(
            "header `{name}` must not be empty"
        )));
    }
    Ok(Some(as_str))
}

/// Verifies an HTTP `X-Veil-Device-Id` + `X-Veil-DPoP` proof strictly obeying ADR-005
/// §3.3.1–3.3.3:
/// 1. Rejects duplicate headers & parses/canonicalizes path, query, and `X-Veil-DPoP` (`401 DPOP_PROOF_INVALID`).
/// 2. Enforces `±dpop_max_skew_secs` (`401 DPOP_CLOCK_SKEW_EXCEEDED` with `server_time_utc`).
/// 3. Enforces session-device binding match (`403 DPOP_SESSION_DEVICE_MISMATCH`).
/// 4. Verifies device existence, user ownership, and `status == Active` (`403 DPOP_DEVICE_REVOKED`).
/// 5. Verifies `Ed25519VerifyingKey::verify_strict` strictly **BEFORE** `DpopNonceStore` insertion.
/// 6. Inserts `(device_id, SHA-256(nonce))` into `DpopNonceStore` (`401 DPOP_REPLAY_DETECTED`).
/// 7. Atomically binds `sessions.device_id` if currently unbound (Level 4 -> Level 5 lock order).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_http_dpop_proof(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    raw_access_token_bytes: &[u8],
    raw_step_up_bytes: &[u8],
    raw_body_bytes: &[u8],
    session_id: Uuid,
    user_id: &UserId,
    session_bound_device_id: Option<&DeviceId>,
) -> Result<VerifiedDevicePop, ServerError> {
    verify_http_dpop_proof_inner(
        state,
        method,
        uri,
        headers,
        raw_access_token_bytes,
        raw_step_up_bytes,
        raw_body_bytes,
        session_id,
        user_id,
        session_bound_device_id,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn verify_http_dpop_proof_inner(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    raw_access_token_bytes: &[u8],
    raw_step_up_bytes: &[u8],
    raw_body_bytes: &[u8],
    session_id: Uuid,
    user_id: &UserId,
    session_bound_device_id: Option<&DeviceId>,
    allow_pending_approval: bool,
) -> Result<VerifiedDevicePop, ServerError> {
    ensure_unique_auth_and_dpop_headers(headers)?;

    let raw_device_id = extract_trimmed_header_str(headers, DEVICE_ID_HEADER)?
        .ok_or(ServerError::DpopProofMissing)?;
    let raw_dpop =
        extract_trimmed_header_str(headers, DPOP_HEADER)?.ok_or(ServerError::DpopProofMissing)?;

    let device_id = DeviceId::new(raw_device_id.to_owned())
        .map_err(|err| ServerError::DpopProofInvalid(format!("invalid X-Veil-Device-Id: {err}")))?;
    let parsed = parse_dpop_proof_header(raw_dpop)
        .map_err(|err| ServerError::DpopProofInvalid(err.to_string()))?;
    let canonical_target = canonicalize_dpop_path_and_query(uri.path(), uri.query())
        .map_err(|err| ServerError::DpopProofInvalid(err.to_string()))?;

    let now = state.clock.now();
    let max_skew_u64 = u64::try_from(state.config.dpop_max_skew_secs).unwrap_or(60);
    if now.timestamp().abs_diff(parsed.timestamp_secs) > max_skew_u64 {
        return Err(ServerError::DpopClockSkewExceeded {
            server_time_utc: now,
        });
    }

    if let Some(bound_device_id) = session_bound_device_id
        && bound_device_id != &device_id
    {
        return Err(ServerError::DpopSessionDeviceMismatch);
    }

    let Some(device) = state.key_vault.find_device_key(&device_id).await? else {
        return Err(ServerError::DpopDeviceRevoked);
    };
    let status_allowed = match device.status {
        DeviceKeyStatus::Active => true,
        DeviceKeyStatus::PendingApproval => allow_pending_approval,
        DeviceKeyStatus::Revoked => false,
    };
    if device.user_id != *user_id || !status_allowed {
        return Err(ServerError::DpopDeviceRevoked);
    }
    if device.status == DeviceKeyStatus::PendingApproval && session_bound_device_id.is_some() {
        return Err(ServerError::DpopSessionDeviceMismatch);
    }

    let pk_ed25519 = device.public_key_ed25519.ok_or_else(|| {
        ServerError::DpopProofInvalid(
            "device does not have an enrolled Ed25519 DPoP public key".to_owned(),
        )
    })?;
    let verifying_key = Ed25519VerifyingKey::try_from_bytes(pk_ed25519).map_err(|err| {
        ServerError::DpopProofInvalid(format!("invalid device Ed25519 public key: {err}"))
    })?;

    let transcript = build_http_dpop_transcript(
        method.as_str(),
        &canonical_target,
        device_id.as_str(),
        &parsed.timestamp_ascii,
        &parsed.nonce_b64url,
        raw_access_token_bytes,
        raw_step_up_bytes,
        raw_body_bytes,
    );

    // ADR-005 §3.3.2 Anti-Exhaustion DoS invariant:
    // Run strict Ed25519 verification strictly BEFORE touching `DpopNonceStore`
    // so forged signatures NEVER consume nonce-store capacity or lock out legitimate nonces.
    verifying_key
        .verify_strict(&transcript, &parsed.signature)
        .map_err(|_| {
            ServerError::DpopProofInvalid("Ed25519 DPoP signature verification failed".to_owned())
        })?;

    let nonce_hash = sha256_digest(&parsed.nonce);
    let ttl_secs = state.config.dpop_max_skew_secs.saturating_mul(2);
    let expires_at = DateTime::from_timestamp(parsed.timestamp_secs.saturating_add(ttl_secs), 0)
        .unwrap_or_else(|| now + TimeDelta::seconds(ttl_secs));
    state
        .dpop_nonces
        .check_and_insert_nonce(&device_id, nonce_hash, expires_at, now)
        .await?;

    // ADR-005 §3.3.3: NEVER bind `sessions.device_id` for `pending_approval` prior to
    // atomic roster activation commit (binding occurs inside Level 5 of the roster commit tx).
    if session_bound_device_id.is_none() && device.status == DeviceKeyStatus::Active {
        state
            .store
            .bind_session_device(session_id, user_id, &device.device_id)
            .await?;
    }

    Ok(VerifiedDevicePop {
        device,
        timestamp_secs: parsed.timestamp_secs,
    })
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Lenient UTF-8 percent-decoder used strictly for Phase 2 ratchet inspection so
/// malformed or non-canonical queries/paths (e.g., `?device_id=%64%65%76...&`) still
/// extract every `device_id` that Axum's `Query`/`Path` extractors would decode.
fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn push_unique_device_id(target: &mut Vec<DeviceId>, device_id: DeviceId) {
    if !target.contains(&device_id) {
        target.push(device_id);
    }
}

/// Extracts `{device_id}` from `/v1/admin/devices/{device_id}/posture` or
/// `/v1/admin/devices/{device_id}/hardware-posture`.
fn extract_admin_device_posture_path_id(path: &str) -> Option<DeviceId> {
    let mut segs = path.split('/');
    match (
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
    ) {
        (
            Some(""),
            Some("v1"),
            Some("admin"),
            Some("devices"),
            Some(raw_dev_id),
            Some("posture" | "hardware-posture"),
            None,
        ) if !raw_dev_id.is_empty() => {
            let decoded = percent_decode_utf8(raw_dev_id)?;
            DeviceId::new(decoded).ok()
        }
        _ => None,
    }
}

/// Extracts `{device_id}` from URI path parameters for `/v1/devices/{device_id}/revoke`,
/// `/v1/admin/devices/{device_id}/posture`, and `/v1/admin/devices/{device_id}/hardware-posture`.
fn extract_path_device_id(path: &str) -> Option<DeviceId> {
    if let Some(admin_dev_id) = extract_admin_device_posture_path_id(path) {
        return Some(admin_dev_id);
    }
    let mut segs = path.split('/');
    match (
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
        segs.next(),
    ) {
        (Some(""), Some("v1"), Some("devices"), Some(raw_dev_id), Some("revoke"), None)
            if !raw_dev_id.is_empty() =>
        {
            let decoded = percent_decode_utf8(raw_dev_id)?;
            DeviceId::new(decoded).ok()
        }
        _ => None,
    }
}

/// Extracts ALL unique `device_id` values referenced in:
/// 1. Every `device_id=...` query parameter occurrence (percent-decoded even when strict
///    RFC 3986 canonicalization would fail, e.g. trailing `&` or duplicate params),
/// 2. Top-level JSON request body (`{"device_id": "..."}`), and
/// 3. URI path parameters (`/v1/devices/{device_id}/revoke`,
///    `/v1/admin/devices/{device_id}/posture`, `/v1/admin/devices/{device_id}/hardware-posture`).
fn extract_referenced_device_ids(uri: &Uri, body_bytes: &[u8]) -> Vec<DeviceId> {
    let mut referenced = Vec::new();

    if let Some(query) = uri.query() {
        for segment in query.split('&') {
            if let Some((raw_key, raw_val)) = segment.split_once('=')
                && let Some(decoded_key) = percent_decode_utf8(raw_key)
                && decoded_key == "device_id"
                && !raw_val.is_empty()
                && let Some(decoded_val) = percent_decode_utf8(raw_val)
                && !decoded_val.is_empty()
                && let Ok(dev_id) = DeviceId::new(decoded_val)
            {
                push_unique_device_id(&mut referenced, dev_id);
            }
        }
    }

    if !body_bytes.is_empty()
        && let Ok(serde_json::Value::Object(map)) =
            serde_json::from_slice::<serde_json::Value>(body_bytes)
    {
        for field in ["device_id", "signer_device_id"] {
            if let Some(serde_json::Value::String(raw_id)) = map.get(field)
                && let Ok(dev_id) = DeviceId::new(raw_id.clone())
            {
                push_unique_device_id(&mut referenced, dev_id);
            }
        }
        if let Some(serde_json::Value::Object(commitment_obj)) = map.get("wkek_commitment")
            && let Some(serde_json::Value::String(raw_id)) = commitment_obj.get("signer_device_id")
            && let Ok(dev_id) = DeviceId::new(raw_id.clone())
        {
            push_unique_device_id(&mut referenced, dev_id);
        }
    }

    if let Some(path_dev_id) = extract_path_device_id(uri.path()) {
        push_unique_device_id(&mut referenced, path_dev_id);
    }

    referenced
}

/// Axum middleware enforcing per-request Ed25519 `DPoP` (`X-Veil-Device-Id` + `X-Veil-DPoP`),
/// duplicate-header fail-closed rejection, Phase 2 one-way downgrade ratchet, and
/// deadlock-free `sessions.device_id` binding (ADR-005 §3.3.1–3.3.3, §4.2).
///
/// Positioned innermost after `require_session -> [require_admin] -> require_totp_step_up`.
pub async fn require_device_pop(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ServerError> {
    ensure_unique_auth_and_dpop_headers(request.headers())?;

    let mut claims = request
        .extensions()
        .get::<SessionClaims>()
        .cloned()
        .ok_or(ServerError::SessionInvalid)?;

    let max_body_bytes = request
        .extensions()
        .get::<DpopMaxBodyBytes>()
        .map_or(DEFAULT_DPOP_MAX_BODY_BYTES, |limit| {
            limit.0.min(DEFAULT_DPOP_MAX_BODY_BYTES)
        });
    let (parts, body) = request.into_parts();
    let body_bytes = axum::body::to_bytes(body, max_body_bytes)
        .await
        .map_err(|err| {
            ServerError::PayloadTooLarge(format!(
                "request body exceeded maximum allowed size of {max_body_bytes} bytes: {err}"
            ))
        })?;

    let device_id_name = HeaderName::from_static(DEVICE_ID_HEADER);
    let dpop_name = HeaderName::from_static(DPOP_HEADER);
    let has_device_id = parts.headers.contains_key(&device_id_name);
    let has_dpop = parts.headers.contains_key(&dpop_name);

    match (has_device_id, has_dpop) {
        (true, true) => {
            let bearer_bytes = extract_trimmed_bearer_bytes(&parts.headers)?;
            let step_up_bytes = extract_optional_trimmed_step_up_bytes(&parts.headers)?;
            let verified = verify_http_dpop_proof(
                &state,
                &parts.method,
                &parts.uri,
                &parts.headers,
                bearer_bytes,
                step_up_bytes,
                &body_bytes,
                claims.session_id,
                &claims.user_id,
                claims.device_id.as_ref(),
            )
            .await?;

            claims.device_id = Some(verified.device.device_id.clone());
            let mut rebuilt = Request::from_parts(parts, Body::from(body_bytes));
            rebuilt.extensions_mut().insert(claims);
            rebuilt.extensions_mut().insert(verified);
            Ok(next.run(rebuilt).await)
        }
        (true, false) | (false, true) => Err(ServerError::DpopProofMissing),
        (false, false) => {
            // Phase 2 one-way downgrade ratchet (ADR-005 §3.3.3, §4.2):
            // Even when `VEIL_REQUIRE_DEVICE_POP=false`, fail closed if:
            // (1) session is already bound to a device, OR
            // (2) any referenced device (query, body, or path) has `public_key_ed25519 IS NOT NULL`
            //     and is either owned by the caller or targeted by an admin device posture route, OR
            // (3) account has >= 1 active device AND all active devices have `public_key_ed25519 IS NOT NULL`.
            if state.config.require_device_pop || claims.device_id.is_some() {
                return Err(ServerError::DpopProofMissing);
            }

            let path_device_target = extract_path_device_id(parts.uri.path());
            for ref_device_id in extract_referenced_device_ids(&parts.uri, &body_bytes) {
                if let Some(device) = state.key_vault.find_device_key(&ref_device_id).await?
                    && device.public_key_ed25519.is_some()
                    && (device.user_id == claims.user_id
                        || (claims.role == AccountRole::Admin
                            && path_device_target.as_ref() == Some(&ref_device_id)))
                {
                    return Err(ServerError::DpopProofMissing);
                }
            }

            let summary = state
                .key_vault
                .summarize_user_active_dpop_devices(&claims.user_id)
                .await?;
            if summary.active_devices >= 1
                && summary.active_devices == summary.active_ed25519_devices
            {
                return Err(ServerError::DpopProofMissing);
            }

            tracing::info!(
                event = "legacy_dpop_absent",
                user_id = %claims.user_id,
                session_id = %claims.session_id,
                path = %parts.uri.path(),
                "allowing legacy request without DPoP headers during Phase 1/2 rollout"
            );

            let rebuilt = Request::from_parts(parts, Body::from(body_bytes));
            Ok(next.run(rebuilt).await)
        }
    }
}

/// Dedicated Axum `DPoP` middleware wired **ONLY** on `POST /v1/identity/roster`
/// (ADR-005 §3.3.3 / §3.1.5).
///
/// Unconditionally requires `X-Veil-Device-Id` + `X-Veil-DPoP` (closing any post-`root/reset`
/// `0 active devices` ratchet bypass when `VEIL_REQUIRE_DEVICE_POP=false`), verifies
/// `Ed25519VerifyingKey::verify_strict` strictly BEFORE `DpopNonceStore` insertion, and
/// permits `DeviceKeyStatus::PendingApproval` WITHOUT binding `sessions.device_id` prior
/// to atomic commit (where the store strictly enforces recovery-activation conditions (a)/(b)).
pub async fn require_device_pop_for_identity_roster(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ServerError> {
    ensure_unique_auth_and_dpop_headers(request.headers())?;

    let mut claims = request
        .extensions()
        .get::<SessionClaims>()
        .cloned()
        .ok_or(ServerError::SessionInvalid)?;

    let (parts, body) = request.into_parts();
    let body_bytes = axum::body::to_bytes(body, DEFAULT_DPOP_MAX_BODY_BYTES)
        .await
        .map_err(|err| {
            ServerError::PayloadTooLarge(format!(
                "request body exceeded maximum allowed size of {DEFAULT_DPOP_MAX_BODY_BYTES} bytes: {err}"
            ))
        })?;

    let device_id_name = HeaderName::from_static(DEVICE_ID_HEADER);
    let dpop_name = HeaderName::from_static(DPOP_HEADER);
    if !parts.headers.contains_key(&device_id_name) || !parts.headers.contains_key(&dpop_name) {
        return Err(ServerError::DpopProofMissing);
    }

    let bearer_bytes = extract_trimmed_bearer_bytes(&parts.headers)?;
    let step_up_bytes = extract_optional_trimmed_step_up_bytes(&parts.headers)?;
    let verified = verify_http_dpop_proof_inner(
        &state,
        &parts.method,
        &parts.uri,
        &parts.headers,
        bearer_bytes,
        step_up_bytes,
        &body_bytes,
        claims.session_id,
        &claims.user_id,
        claims.device_id.as_ref(),
        true,
    )
    .await?;

    if verified.device.status == DeviceKeyStatus::Active {
        claims.device_id = Some(verified.device.device_id.clone());
    }
    let mut rebuilt = Request::from_parts(parts, Body::from(body_bytes));
    rebuilt.extensions_mut().insert(claims);
    rebuilt.extensions_mut().insert(verified);
    Ok(next.run(rebuilt).await)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[tokio::test]
    async fn in_memory_dpop_nonce_store_rejects_replay_reuses_after_expiry_and_fails_closed_on_saturation()
     {
        let store = InMemoryDpopNonceStore::with_max_entries(2);
        let dev_a = DeviceId::new("dev_a").unwrap();
        let dev_b = DeviceId::new("dev_b").unwrap();
        let now = DateTime::from_timestamp(1_760_000_000, 0).unwrap();
        let exp1 = now + TimeDelta::seconds(120);
        let exp2 = now + TimeDelta::seconds(180);

        // Fresh insert succeeds.
        store
            .check_and_insert_nonce(&dev_a, [1u8; 32], exp1, now)
            .await
            .unwrap();
        // Same (device_id, nonce_hash) before expiry is rejected as replay.
        assert_eq!(
            store
                .check_and_insert_nonce(&dev_a, [1u8; 32], exp1, now + TimeDelta::seconds(10))
                .await,
            Err(ServerError::DpopReplayDetected)
        );
        // Same nonce hash for a different device is distinct and succeeds.
        store
            .check_and_insert_nonce(&dev_b, [1u8; 32], exp2, now)
            .await
            .unwrap();
        assert_eq!(store.len(), 2);

        // Store is now at capacity (2): third unexpired nonce MUST fail closed (429),
        // NEVER evicting unexpired nonces!
        let sat = store
            .check_and_insert_nonce(&dev_a, [2u8; 32], exp2, now + TimeDelta::seconds(5))
            .await
            .unwrap_err();
        assert!(matches!(
            sat,
            ServerError::TooManyRequests {
                code: "DPOP_NONCE_STORE_SATURATED",
                ..
            }
        ));
        // Previously stored unexpired nonces remain protected against replay.
        assert_eq!(
            store
                .check_and_insert_nonce(&dev_a, [1u8; 32], exp1, now + TimeDelta::seconds(6))
                .await,
            Err(ServerError::DpopReplayDetected)
        );

        // Once exp1 expires, pruning frees capacity and allows reuse/insertion.
        let after_exp1 = exp1 + TimeDelta::seconds(1);
        store
            .check_and_insert_nonce(
                &dev_a,
                [1u8; 32],
                after_exp1 + TimeDelta::seconds(120),
                after_exp1,
            )
            .await
            .unwrap();
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn ensure_unique_auth_and_dpop_headers_rejects_every_duplicate_header() {
        for name in [
            header::AUTHORIZATION,
            HeaderName::from_static(STEP_UP_HEADER),
            HeaderName::from_static(DEVICE_ID_HEADER),
            HeaderName::from_static(DPOP_HEADER),
        ] {
            let mut headers = HeaderMap::new();
            headers.append(name.clone(), HeaderValue::from_static("first"));
            assert!(ensure_unique_auth_and_dpop_headers(&headers).is_ok());
            headers.append(name, HeaderValue::from_static("second"));
            assert!(matches!(
                ensure_unique_auth_and_dpop_headers(&headers),
                Err(ServerError::DpopProofInvalid(_))
            ));
        }
    }

    #[test]
    fn extract_referenced_device_ids_covers_multi_query_percent_encoded_body_and_paths() {
        // Duplicate query params + percent-encoded key/value + trailing '&' (malformed RFC 3986).
        let uri: Uri =
            "/v1/keys/envelopes/res_1?workspace_id=ws_1&device_id=dev_v2&%64evice_id=%64%65%76%5f%76%33&"
                .parse()
                .unwrap();
        let ids = extract_referenced_device_ids(&uri, br#"{"device_id":"dev_body"}"#);
        assert_eq!(
            ids,
            vec![
                DeviceId::new("dev_v2").unwrap(),
                DeviceId::new("dev_v3").unwrap(),
                DeviceId::new("dev_body").unwrap(),
            ]
        );

        // Path parameter on `/v1/devices/{device_id}/revoke` (including percent-encoded).
        let revoke_uri: Uri = "/v1/devices/dev%5Frev%5Fv3/revoke".parse().unwrap();
        assert_eq!(
            extract_referenced_device_ids(&revoke_uri, b""),
            vec![DeviceId::new("dev_rev_v3").unwrap()]
        );
        assert!(extract_admin_device_posture_path_id(revoke_uri.path()).is_none());

        // Path parameters on `/v1/admin/devices/{device_id}/posture` and `/hardware-posture`.
        let posture_uri: Uri = "/v1/admin/devices/dev_admin_v3/posture".parse().unwrap();
        assert_eq!(
            extract_referenced_device_ids(&posture_uri, b""),
            vec![DeviceId::new("dev_admin_v3").unwrap()]
        );
        assert_eq!(
            extract_admin_device_posture_path_id(posture_uri.path()),
            Some(DeviceId::new("dev_admin_v3").unwrap())
        );

        let hw_uri: Uri = "/v1/admin/devices/dev%5Fhw%5Fv3/hardware-posture"
            .parse()
            .unwrap();
        assert_eq!(
            extract_referenced_device_ids(&hw_uri, b""),
            vec![DeviceId::new("dev_hw_v3").unwrap()]
        );
        assert_eq!(
            extract_admin_device_posture_path_id(hw_uri.path()),
            Some(DeviceId::new("dev_hw_v3").unwrap())
        );
    }

    #[tokio::test]
    async fn in_memory_dpop_nonce_store_enforces_per_device_cap_without_starving_other_devices() {
        let store = InMemoryDpopNonceStore::with_limits(8, 2);
        let abusive = DeviceId::new("dev_abusive").unwrap();
        let honest = DeviceId::new("dev_honest").unwrap();
        let now = DateTime::from_timestamp(1_760_000_000, 0).unwrap();
        let exp1 = now + TimeDelta::seconds(60);
        let exp2 = now + TimeDelta::seconds(120);

        store
            .check_and_insert_nonce(&abusive, [1u8; 32], exp1, now)
            .await
            .unwrap();
        store
            .check_and_insert_nonce(&abusive, [2u8; 32], exp2, now)
            .await
            .unwrap();

        // Third unexpired nonce for `abusive` hits its per-device cap (2) -> 429.
        let err = store
            .check_and_insert_nonce(&abusive, [3u8; 32], exp2, now)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ServerError::TooManyRequests {
                code: "DPOP_NONCE_STORE_SATURATED",
                ..
            }
        ));

        // Meanwhile, `honest` is completely unaffected and can insert up to its own cap!
        store
            .check_and_insert_nonce(&honest, [10u8; 32], exp1, now)
            .await
            .unwrap();
        store
            .check_and_insert_nonce(&honest, [11u8; 32], exp2, now)
            .await
            .unwrap();
        assert_eq!(store.len(), 4);

        // Once `exp1` expires, `abusive` recovers a slot cleanly without leaking counts.
        store
            .check_and_insert_nonce(&abusive, [3u8; 32], exp2 + TimeDelta::seconds(60), exp1)
            .await
            .unwrap();
        assert_eq!(store.len(), 3);
    }
}
