//! Client-side RFC 8032 Ed25519 capability claim offline verification.
//!
//! Matches the canonical JSON signing format emitted by `veil-server` (`Story #19` & `#22`):
//! `b"veil-v1-capability-claim\n" || canonical_json_bytes(&claims)`.

use core::fmt;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeDelta, Utc};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use veil_core::{DeviceId, ResourceId, WorkspaceId};

use crate::client::{KeyEnvelopeAccessResponseDto, VeilApiClient};
use crate::error::CliError;
use crate::session::{LocalSession, SessionStore, ensure_secure_dir, write_secure_file_atomic};

/// Filename storing pinned server Ed25519 capability verifying keys inside `<config-dir>`.
pub const CAPABILITY_PINS_FILENAME: &str = "capability_pins.json";

/// Current schema version for `<config-dir>/capability_pins.json`.
pub const CAPABILITY_PINS_SCHEMA_VERSION: u16 = 1;

/// Domain separation prefix bound into every Ed25519 capability claim signature.
pub const CAPABILITY_CLAIM_SIGNING_DOMAIN: &[u8] = b"veil-v1-capability-claim\n";

/// Canonical signature algorithm identifier for capability claims.
pub const CAPABILITY_SIGNATURE_ALGORITHM: &str = "ed25519";

/// Length in bytes of an Ed25519 public verifying key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Maximum forward clock skew tolerated on `issued_at` relative to the local client clock.
const MAX_ISSUED_AT_CLOCK_SKEW_SECS: i64 = 30;

/// Effective client access mode returned in a server-signed capability claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityAccessMode {
    /// Client must enforce view-only rendering (no save/export/modify/update).
    ViewOnly,
    /// Client may open, export, and update the document.
    Editable,
}

impl CapabilityAccessMode {
    /// Returns the canonical wire label (`"view_only"` or `"editable"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ViewOnly => "view_only",
            Self::Editable => "editable",
        }
    }
}

impl fmt::Display for CapabilityAccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Public Ed25519 verifying key metadata returned by `GET /v1/keys/capability-public-key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityPublicKeyDto {
    /// Stable identifier derived from the verifying key's SHA-256 fingerprint.
    pub server_key_id: String,
    /// Signature algorithm (`"ed25519"`).
    pub algorithm: String,
    /// Standard Base64-encoded 32-byte Ed25519 verifying key.
    pub public_key_b64: String,
    /// Lowercase hex SHA-256 fingerprint of the 32-byte verifying key.
    pub fingerprint_sha256: String,
}

impl CapabilityPublicKeyDto {
    /// Decodes and validates the 32-byte Ed25519 verifying key, verifying its
    /// `algorithm`, `fingerprint_sha256`, and `server_key_id` consistency.
    pub fn verifying_key_bytes(&self) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], CliError> {
        if self.algorithm != CAPABILITY_SIGNATURE_ALGORITHM {
            return Err(CliError::CapabilityDenied(format!(
                "unsupported server capability key algorithm `{}`",
                self.algorithm
            )));
        }
        let decoded = BASE64_STANDARD
            .decode(self.public_key_b64.trim())
            .map_err(|_| {
                CliError::CapabilityDenied(
                    "server capability public_key_b64 is not valid standard Base64".to_owned(),
                )
            })?;
        let bytes: [u8; ED25519_PUBLIC_KEY_LEN] = decoded.try_into().map_err(|_| {
            CliError::CapabilityDenied(format!(
                "server capability verifying key must be exactly {ED25519_PUBLIC_KEY_LEN} bytes"
            ))
        })?;

        let computed_fp = hex::encode(Sha256::digest(bytes));
        if computed_fp != self.fingerprint_sha256 {
            return Err(CliError::CapabilityDenied(
                "server capability public key fingerprint mismatch".to_owned(),
            ));
        }

        let expected_key_id = format!("cap_ed25519_{}", &computed_fp[..16]);
        if self.server_key_id != expected_key_id {
            return Err(CliError::CapabilityDenied(
                "server capability server_key_id does not match verifying key fingerprint"
                    .to_owned(),
            ));
        }

        Ok(bytes)
    }
}

/// Canonical capability claims signed by the Orchestration Server upon
/// authorized key envelope retrieval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityClaimsDto {
    /// Unique identifier for this issued capability claim.
    pub claim_id: Uuid,
    /// Opaque user identifier authorized for this retrieval.
    pub user_id: String,
    /// Opaque active device identifier authorized to unwrap the returned envelope(s).
    pub device_id: String,
    /// Opaque workspace identifier owning the resource.
    pub workspace_id: String,
    /// Opaque resource identifier whose wrapped key envelope(s) were released.
    pub resource_id: String,
    /// Current monotonic resource key version bound to this capability.
    pub key_version: u32,
    /// Narrowed effective client access mode (`view_only` or `editable`).
    pub access_mode: CapabilityAccessMode,
    /// Whether the client MUST render a visible/forensic watermark overlay.
    pub watermark_required: bool,
    /// Optional non-secret watermark policy label (e.g. `"CONFIDENTIAL"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_label: Option<String>,
    /// Claim issuance timestamp in UTC.
    pub issued_at: DateTime<Utc>,
    /// Claim expiration timestamp in UTC.
    pub expires_at: DateTime<Utc>,
    /// Server Ed25519 key identifier matching `GET /v1/keys/capability-public-key`.
    pub server_key_id: String,
    /// Anti-replay retrieval nonce bound to the ephemeral exchange session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieval_nonce: Option<String>,
    /// Current opaque encrypted blob identifier in blind storage bound to this retrieval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_blob_id: Option<String>,
    /// Lowercase 64-hex SHA-256 of the committed ciphertext blob (`None` on uncommitted legacy rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_blob_sha256_hex: Option<String>,
    /// Unified strictly monotonic revision counter (`None` whenever `current_blob_sha256_hex` is `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<u64>,
}

impl CapabilityClaimsDto {
    /// Computes the deterministic domain-separated bytes signed by Ed25519.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, CliError> {
        let value = serde_json::to_value(self).map_err(|_| {
            CliError::Serialization(
                "failed to encode capability claims for verification".to_owned(),
            )
        })?;
        let canonical_json = canonical_json_bytes(&value);
        let mut msg =
            Vec::with_capacity(CAPABILITY_CLAIM_SIGNING_DOMAIN.len() + canonical_json.len());
        msg.extend_from_slice(CAPABILITY_CLAIM_SIGNING_DOMAIN);
        msg.extend_from_slice(&canonical_json);
        Ok(msg)
    }
}

/// Expected request context that a verified [`SignedCapabilityClaimDto`] must match.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedCapabilityContext<'a> {
    /// Expected authenticated user identifier.
    pub user_id: &'a str,
    /// Expected active device identifier.
    pub device_id: &'a str,
    /// Expected opaque workspace identifier.
    pub workspace_id: &'a str,
    /// Expected opaque resource identifier.
    pub resource_id: &'a str,
    /// Expected current monotonic resource key version.
    pub key_version: u32,
    /// Expected single-use anti-replay retrieval nonce bound to the exchange session.
    pub retrieval_nonce: &'a str,
}

/// Ed25519-signed capability claim returned alongside authorized wrapped key envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCapabilityClaimDto {
    /// Canonical policy capability claims verified by the client.
    pub claims: CapabilityClaimsDto,
    /// Signature algorithm identifier (`"ed25519"`).
    pub signature_algorithm: String,
    /// Standard Base64-encoded 64-byte Ed25519 signature over `claims.canonical_signing_bytes()`.
    pub signature_b64: String,
}

impl SignedCapabilityClaimDto {
    /// Offline-verifies the Ed25519 signature, server key binding, temporal validity
    /// window, and request context bindings (`user_id`, `device_id`, `workspace_id`,
    /// `resource_id`, `key_version`, and anti-replay `retrieval_nonce`).
    pub fn verify_strict(
        &self,
        server_key: &CapabilityPublicKeyDto,
        expected: &ExpectedCapabilityContext<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), CliError> {
        if self.signature_algorithm != CAPABILITY_SIGNATURE_ALGORITHM {
            return Err(CliError::CapabilityDenied(format!(
                "unsupported capability signature algorithm `{}`",
                self.signature_algorithm
            )));
        }
        if self.claims.server_key_id != server_key.server_key_id {
            return Err(CliError::CapabilityDenied(
                "capability claim server_key_id does not match server verifying key".to_owned(),
            ));
        }

        let verifying_key_bytes = server_key.verifying_key_bytes()?;
        let sig_bytes = BASE64_STANDARD
            .decode(self.signature_b64.trim())
            .map_err(|_| {
                CliError::CapabilityDenied(
                    "capability signature_b64 is not valid Base64".to_owned(),
                )
            })?;
        let sig_arr: [u8; ED25519_SIGNATURE_LEN] = sig_bytes.try_into().map_err(|_| {
            CliError::CapabilityDenied(format!(
                "Ed25519 capability signature must be exactly {ED25519_SIGNATURE_LEN} bytes"
            ))
        })?;

        let signing_msg = self.claims.canonical_signing_bytes()?;
        let peer_public_key = UnparsedPublicKey::new(&ED25519, verifying_key_bytes);
        peer_public_key
            .verify(&signing_msg, &sig_arr)
            .map_err(|_| {
                CliError::CapabilityDenied(
                    "Ed25519 capability claim signature verification failed".to_owned(),
                )
            })?;

        if self.claims.expires_at <= self.claims.issued_at {
            return Err(CliError::CapabilityDenied(
                "capability claim has invalid validity window (expires_at <= issued_at)".to_owned(),
            ));
        }
        if now > self.claims.expires_at {
            return Err(CliError::CapabilityDenied(
                "capability claim has expired".to_owned(),
            ));
        }
        if self.claims.issued_at > now + TimeDelta::seconds(MAX_ISSUED_AT_CLOCK_SKEW_SECS) {
            return Err(CliError::CapabilityDenied(
                "capability claim issued_at is in the future".to_owned(),
            ));
        }

        if self.claims.user_id != expected.user_id
            || self.claims.device_id != expected.device_id
            || self.claims.workspace_id != expected.workspace_id
            || self.claims.resource_id != expected.resource_id
            || self.claims.key_version != expected.key_version
        {
            return Err(CliError::CapabilityDenied(
                "capability claim identity/resource/version binding mismatch".to_owned(),
            ));
        }

        let Some(nonce) = self.claims.retrieval_nonce.as_deref() else {
            return Err(CliError::CapabilityDenied(
                "capability claim is missing required anti-replay retrieval_nonce".to_owned(),
            ));
        };
        if !constant_time_eq_bytes(nonce.as_bytes(), expected.retrieval_nonce.as_bytes()) {
            return Err(CliError::CapabilityDenied(
                "capability claim retrieval_nonce does not match ephemeral exchange session"
                    .to_owned(),
            ));
        }

        // ADR-005 §3.5.1 structural freshness invariants on signed CapabilityClaims.
        if self.claims.current_blob_id.as_deref() == Some("") {
            return Err(CliError::CapabilityDenied(
                "capability claim current_blob_id must not be empty".to_owned(),
            ));
        }
        if self.claims.current_blob_sha256_hex.is_some() != self.claims.current_revision.is_some() {
            return Err(CliError::CapabilityDenied(
                "capability claim must emit both current_blob_sha256_hex and current_revision or neither"
                    .to_owned(),
            ));
        }
        if self.claims.current_revision == Some(0) {
            return Err(CliError::CapabilityDenied(
                "capability claim current_revision must be >= 1 when present".to_owned(),
            ));
        }
        if let Some(ref sha_hex) = self.claims.current_blob_sha256_hex
            && (sha_hex.len() != 64
                || !sha_hex
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        {
            return Err(CliError::CapabilityDenied(
                "capability claim current_blob_sha256_hex must be 64-char lowercase hex".to_owned(),
            ));
        }

        Ok(())
    }
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Deterministic canonical JSON encoder matching `veil-server::audit::canonical_json_bytes`.
pub(crate) fn canonical_json_bytes(value: &serde_json::Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(b) => {
            out.extend_from_slice(if *b { b"true" } else { b"false" });
        }
        serde_json::Value::Number(n) => {
            out.extend_from_slice(n.to_string().as_bytes());
        }
        serde_json::Value::String(s) => {
            if let Ok(encoded) = serde_json::to_vec(s) {
                out.extend_from_slice(&encoded);
            }
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(encoded_key) = serde_json::to_vec(key) {
                    out.extend_from_slice(&encoded_key);
                }
                out.push(b':');
                if let Some(val) = map.get(key) {
                    write_canonical_json(val, out);
                }
            }
            out.push(b'}');
        }
    }
}

/// Pinned Orchestration Server Ed25519 capability verifying key entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityKeyPin {
    /// Pinned server Ed25519 key identifier (`cap_ed25519_<16-hex>`).
    pub server_key_id: String,
    /// Pinned standard Base64-encoded 32-byte Ed25519 verifying key.
    pub public_key_b64: String,
    /// Pinned lowercase hex SHA-256 fingerprint of the 32-byte verifying key.
    pub fingerprint_sha256: String,
    /// UTC timestamp when this verifying key was pinned.
    pub pinned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CapabilityPinsFile {
    version: u16,
    pins: BTreeMap<String, CapabilityKeyPin>,
}

/// Persists TOFU and explicitly verified server Ed25519 capability verifying key pins
/// under `<config-dir>/capability_pins.json` with owner-only `0o600` permissions.
#[derive(Debug, Clone)]
pub struct CapabilityPinStore {
    path: PathBuf,
}

impl CapabilityPinStore {
    /// Creates a [`CapabilityPinStore`] rooted inside `session_store.config_dir()`.
    #[must_use]
    pub fn from_session_store(session_store: &SessionStore) -> Self {
        Self {
            path: session_store.config_dir().join(CAPABILITY_PINS_FILENAME),
        }
    }

    /// Returns the filesystem path of the pins file.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Validates `server_key` self-consistency and enforces either an explicit configured
    /// SHA-256 fingerprint pin or Trust-On-First-Use (TOFU) pinning for `server_url`.
    ///
    /// Fails closed with [`CliError::CapabilityDenied`] if the server's verifying key
    /// fingerprint does not match the explicit pin or differs from an existing local TOFU pin.
    pub fn verify_and_pin(
        &self,
        server_url: &str,
        server_key: &CapabilityPublicKeyDto,
        explicit_fingerprint: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), CliError> {
        let _ = server_key.verifying_key_bytes()?;

        let normalized_url = server_url.trim().trim_end_matches('/').to_owned();
        let mut pins_file = self.load_or_default()?;

        if let Some(raw_expected_fp) = explicit_fingerprint {
            let expected_fp = normalize_sha256_hex(raw_expected_fp)?;
            if !constant_time_eq_bytes(
                server_key.fingerprint_sha256.as_bytes(),
                expected_fp.as_bytes(),
            ) {
                return Err(CliError::CapabilityDenied(
                    "server capability verifying key fingerprint does not match configured pin"
                        .to_owned(),
                ));
            }
            pins_file.pins.insert(
                normalized_url,
                CapabilityKeyPin {
                    server_key_id: server_key.server_key_id.clone(),
                    public_key_b64: server_key.public_key_b64.clone(),
                    fingerprint_sha256: server_key.fingerprint_sha256.clone(),
                    pinned_at: now,
                },
            );
            return self.save(&pins_file);
        }

        if let Some(existing) = pins_file.pins.get(&normalized_url) {
            if !constant_time_eq_bytes(
                existing.fingerprint_sha256.as_bytes(),
                server_key.fingerprint_sha256.as_bytes(),
            ) || !constant_time_eq_bytes(
                existing.public_key_b64.as_bytes(),
                server_key.public_key_b64.as_bytes(),
            ) || existing.server_key_id != server_key.server_key_id
            {
                return Err(CliError::CapabilityDenied(format!(
                    "server capability verifying key for `{normalized_url}` changed unexpectedly \
                     (pinned `{}`, received `{}`); pass --server-capability-key-fingerprint to \
                     explicitly authorize a key rotation",
                    existing.server_key_id, server_key.server_key_id
                )));
            }
            return Ok(());
        }

        pins_file.pins.insert(
            normalized_url,
            CapabilityKeyPin {
                server_key_id: server_key.server_key_id.clone(),
                public_key_b64: server_key.public_key_b64.clone(),
                fingerprint_sha256: server_key.fingerprint_sha256.clone(),
                pinned_at: now,
            },
        );
        self.save(&pins_file)
    }

    fn load_or_default(&self) -> Result<CapabilityPinsFile, CliError> {
        let raw = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(CapabilityPinsFile {
                    version: CAPABILITY_PINS_SCHEMA_VERSION,
                    pins: BTreeMap::new(),
                });
            }
            Err(err) => return Err(CliError::Io(err)),
        };

        let parsed: CapabilityPinsFile = serde_json::from_slice(&raw)
            .map_err(|_| CliError::Config("pinned capability keys file is malformed".to_owned()))?;
        if parsed.version != CAPABILITY_PINS_SCHEMA_VERSION {
            return Err(CliError::Config(format!(
                "unsupported capability pins schema version {}",
                parsed.version
            )));
        }
        Ok(parsed)
    }

    fn save(&self, file: &CapabilityPinsFile) -> Result<(), CliError> {
        if let Some(parent) = self.path.parent() {
            ensure_secure_dir(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(file).map_err(|_| {
            CliError::Serialization("failed to serialize capability key pins".to_owned())
        })?;
        write_secure_file_atomic(&self.path, &bytes)
    }
}

fn normalize_sha256_hex(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CliError::Config(
            "server capability key fingerprint must be a 64-character hex SHA-256 digest"
                .to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Executes the full ephemeral key-retrieval handshake against `veil-server` and
/// offline-verifies the returned Ed25519 [`SignedCapabilityClaimDto`] signature,
/// pinned server verifying key, validity window, resource/version bindings, and
/// single-use anti-replay nonce.
#[allow(clippy::too_many_arguments)]
pub async fn ephemeral_retrieve_verified(
    api: &VeilApiClient,
    store: &SessionStore,
    session: &LocalSession,
    pinned_capability_key_fingerprint: Option<&str>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    device_id: &DeviceId,
    access_mode: Option<CapabilityAccessMode>,
    now: DateTime<Utc>,
) -> Result<KeyEnvelopeAccessResponseDto, CliError> {
    let server_key = api.capability_public_key().await?;
    let pin_store = CapabilityPinStore::from_session_store(store);
    pin_store.verify_and_pin(
        api.base_url(),
        &server_key,
        pinned_capability_key_fingerprint,
        now,
    )?;

    let mut exchange = api
        .create_exchange_session(
            &session.access_token,
            session.step_up_token.as_ref(),
            workspace_id,
            resource_id,
            device_id,
            access_mode,
        )
        .await?;

    let retrieve_res = api
        .retrieve_key_envelopes(
            &session.access_token,
            session.step_up_token.as_ref(),
            workspace_id,
            resource_id,
            device_id,
            exchange.exchange_session_id,
            &exchange.retrieval_nonce,
            access_mode,
        )
        .await;

    let response = match retrieve_res {
        Ok(resp) => resp,
        Err(err) => {
            exchange.retrieval_nonce.purge();
            return Err(err);
        }
    };

    let expected = ExpectedCapabilityContext {
        user_id: &session.user_id,
        device_id: device_id.as_str(),
        workspace_id: workspace_id.as_str(),
        resource_id: resource_id.as_str(),
        key_version: response.current_key_version,
        retrieval_nonce: exchange.retrieval_nonce.expose_secret(),
    };
    let verify_res = response
        .capability_claim
        .verify_strict(&server_key, &expected, now);
    exchange.retrieval_nonce.purge();
    verify_res?;
    response.verify_capability_freshness_consistency()?;

    Ok(response)
}

/// Returns `true` when an HTTP `403` policy denial on an `Editable` capability probe
/// indicates the caller lacks edit permission but may still hold read (`ViewOnly`) access.
#[must_use]
pub fn is_editable_probe_fallback_code(code: &str) -> bool {
    matches!(
        code,
        "ROLE_INSUFFICIENT"
            | "VIEW_ONLY_CONSTRAINT"
            | "EXPLICIT_ABAC_DENY"
            | "ABAC_POLICY_NOT_SATISFIED"
    )
}

/// Executes [`ephemeral_retrieve_verified`] probing `Editable` first and falling back
/// to a fresh `ViewOnly` retrieval only when the server denies edit authorization due
/// to insufficient role or ABAC edit constraints (Story #160.1 Option A).
#[allow(clippy::too_many_arguments)]
pub async fn ephemeral_retrieve_best_available(
    api: &VeilApiClient,
    store: &SessionStore,
    session: &LocalSession,
    pinned_capability_key_fingerprint: Option<&str>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    device_id: &DeviceId,
    now: DateTime<Utc>,
) -> Result<KeyEnvelopeAccessResponseDto, CliError> {
    match ephemeral_retrieve_verified(
        api,
        store,
        session,
        pinned_capability_key_fingerprint,
        workspace_id,
        resource_id,
        device_id,
        Some(CapabilityAccessMode::Editable),
        now,
    )
    .await
    {
        Ok(resp) => Ok(resp),
        Err(CliError::Server {
            status: 403,
            ref code,
            ..
        }) if is_editable_probe_fallback_code(code) => {
            ephemeral_retrieve_verified(
                api,
                store,
                session,
                pinned_capability_key_fingerprint,
                workspace_id,
                resource_id,
                device_id,
                Some(CapabilityAccessMode::ViewOnly),
                now,
            )
            .await
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use tempfile::tempdir;

    use super::*;

    fn build_signed_claim(
        seed: [u8; 32],
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
        access_mode: CapabilityAccessMode,
    ) -> (CapabilityPublicKeyDto, SignedCapabilityClaimDto) {
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let vk_bytes: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let fp = hex::encode(Sha256::digest(vk_bytes));
        let server_key_id = format!("cap_ed25519_{}", &fp[..16]);

        let pubkey = CapabilityPublicKeyDto {
            server_key_id: server_key_id.clone(),
            algorithm: CAPABILITY_SIGNATURE_ALGORITHM.to_owned(),
            public_key_b64: BASE64_STANDARD.encode(vk_bytes),
            fingerprint_sha256: fp,
        };

        let claims = CapabilityClaimsDto {
            claim_id: Uuid::new_v4(),
            user_id: "usr_alice".to_owned(),
            device_id: "dev_alice_01".to_owned(),
            workspace_id: "ws_test".to_owned(),
            resource_id: "res_doc_01".to_owned(),
            key_version: 2,
            access_mode,
            watermark_required: false,
            watermark_label: None,
            issued_at,
            expires_at,
            server_key_id,
            retrieval_nonce: Some("nonce_abc123".to_owned()),
            current_blob_id: None,
            current_blob_sha256_hex: None,
            current_revision: None,
        };

        let msg = claims.canonical_signing_bytes().unwrap();
        let sig = kp.sign(&msg);
        let signed = SignedCapabilityClaimDto {
            claims,
            signature_algorithm: CAPABILITY_SIGNATURE_ALGORITHM.to_owned(),
            signature_b64: BASE64_STANDARD.encode(sig.as_ref()),
        };

        (pubkey, signed)
    }

    #[test]
    fn verifies_valid_claim_and_rejects_tampering_expiry_key_id_and_nonce_mismatch() {
        let issued = Utc.timestamp_opt(1_750_000_000, 0).single().unwrap();
        let expires = issued + TimeDelta::seconds(300);
        let (pubkey, signed) =
            build_signed_claim([0x11; 32], issued, expires, CapabilityAccessMode::ViewOnly);

        let expected = ExpectedCapabilityContext {
            user_id: "usr_alice",
            device_id: "dev_alice_01",
            workspace_id: "ws_test",
            resource_id: "res_doc_01",
            key_version: 2,
            retrieval_nonce: "nonce_abc123",
        };

        // Valid within window.
        assert!(
            signed
                .verify_strict(&pubkey, &expected, issued + TimeDelta::seconds(10))
                .is_ok()
        );

        // Tampered server_key_id must fail closed in verifying_key_bytes.
        let mut tampered_key_id = pubkey.clone();
        tampered_key_id.server_key_id = "cap_ed25519_0000000000000000".to_owned();
        assert!(matches!(
            tampered_key_id.verifying_key_bytes(),
            Err(CliError::CapabilityDenied(_))
        ));

        // Expired claim fails closed.
        let expired_err = signed
            .verify_strict(&pubkey, &expected, expires + TimeDelta::seconds(1))
            .unwrap_err();
        assert!(matches!(expired_err, CliError::CapabilityDenied(_)));

        // Tampering access_mode from ViewOnly -> Editable fails Ed25519 verification.
        let mut tampered = signed.clone();
        tampered.claims.access_mode = CapabilityAccessMode::Editable;
        assert!(matches!(
            tampered.verify_strict(&pubkey, &expected, issued),
            Err(CliError::CapabilityDenied(_))
        ));

        // Nonce mismatch fails closed.
        let wrong_nonce = ExpectedCapabilityContext {
            retrieval_nonce: "nonce_other",
            ..expected
        };
        assert!(matches!(
            signed.verify_strict(&pubkey, &wrong_nonce, issued),
            Err(CliError::CapabilityDenied(_))
        ));

        // Wrong server verifying key fails closed.
        let (other_pubkey, _) =
            build_signed_claim([0x22; 32], issued, expires, CapabilityAccessMode::ViewOnly);
        assert!(matches!(
            signed.verify_strict(&other_pubkey, &expected, issued),
            Err(CliError::CapabilityDenied(_))
        ));
    }

    #[test]
    fn capability_pin_store_enforces_tofu_and_explicit_fingerprint_pinning() {
        let tmp = tempdir().unwrap();
        let store = SessionStore::new(tmp.path().join("cfg"));
        let pin_store = CapabilityPinStore::from_session_store(&store);

        let now = Utc.timestamp_opt(1_750_000_000, 0).single().unwrap();
        let (key_a, _) = build_signed_claim(
            [0x33; 32],
            now,
            now + TimeDelta::seconds(300),
            CapabilityAccessMode::Editable,
        );
        let (key_b, _) = build_signed_claim(
            [0x44; 32],
            now,
            now + TimeDelta::seconds(300),
            CapabilityAccessMode::Editable,
        );

        // First contact pins key_a via TOFU.
        pin_store
            .verify_and_pin("http://127.0.0.1:8443", &key_a, None, now)
            .unwrap();
        assert!(pin_store.path().exists());

        // Subsequent contact with same key succeeds.
        pin_store
            .verify_and_pin("http://127.0.0.1:8443/", &key_a, None, now)
            .unwrap();

        // Unexpected server verifying-key substitution fails closed.
        let sub_err = pin_store
            .verify_and_pin("http://127.0.0.1:8443", &key_b, None, now)
            .unwrap_err();
        assert!(matches!(sub_err, CliError::CapabilityDenied(_)));

        // Explicit fingerprint mismatch fails closed.
        let mismatch_err = pin_store
            .verify_and_pin(
                "http://127.0.0.1:8443",
                &key_b,
                Some(&key_a.fingerprint_sha256),
                now,
            )
            .unwrap_err();
        assert!(matches!(mismatch_err, CliError::CapabilityDenied(_)));

        // Explicit authorization of rotated key_b updates the pin cleanly.
        pin_store
            .verify_and_pin(
                "http://127.0.0.1:8443",
                &key_b,
                Some(&key_b.fingerprint_sha256),
                now,
            )
            .unwrap();
        pin_store
            .verify_and_pin("http://127.0.0.1:8443", &key_b, None, now)
            .unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn capability_claim_enforces_adr005_structural_freshness_and_response_consistency() {
        let issued = Utc.timestamp_opt(1_750_000_000, 0).single().unwrap();
        let expires = issued + TimeDelta::seconds(300);
        let kp = Ed25519KeyPair::from_seed_unchecked(&[0x55; 32]).unwrap();
        let pub_bytes = kp.public_key().as_ref();
        let fp = hex::encode(Sha256::digest(pub_bytes));
        let server_key_id = format!("cap_ed25519_{}", &fp[..16]);
        let pubkey = CapabilityPublicKeyDto {
            server_key_id: server_key_id.clone(),
            algorithm: CAPABILITY_SIGNATURE_ALGORITHM.to_owned(),
            public_key_b64: BASE64_STANDARD.encode(pub_bytes),
            fingerprint_sha256: fp,
        };
        let expected = ExpectedCapabilityContext {
            user_id: "usr_alice",
            device_id: "dev_alice_01",
            workspace_id: "ws_test",
            resource_id: "res_doc_01",
            key_version: 1,
            retrieval_nonce: "nonce_abc123",
        };
        let sign_claims = |blob_id: Option<&str>, sha: Option<&str>, rev: Option<u64>| {
            let claims = CapabilityClaimsDto {
                claim_id: Uuid::new_v4(),
                user_id: "usr_alice".to_owned(),
                device_id: "dev_alice_01".to_owned(),
                workspace_id: "ws_test".to_owned(),
                resource_id: "res_doc_01".to_owned(),
                key_version: 1,
                access_mode: CapabilityAccessMode::Editable,
                watermark_required: false,
                watermark_label: None,
                issued_at: issued,
                expires_at: expires,
                server_key_id: server_key_id.clone(),
                retrieval_nonce: Some("nonce_abc123".to_owned()),
                current_blob_id: blob_id.map(str::to_owned),
                current_blob_sha256_hex: sha.map(str::to_owned),
                current_revision: rev,
            };
            let msg = claims.canonical_signing_bytes().unwrap();
            let sig = kp.sign(&msg);
            SignedCapabilityClaimDto {
                claims,
                signature_algorithm: CAPABILITY_SIGNATURE_ALGORITHM.to_owned(),
                signature_b64: BASE64_STANDARD.encode(sig.as_ref()),
            }
        };

        let valid_sha = "ab".repeat(32);

        // Valid committed claim passes verify_strict.
        let valid_comm = sign_claims(Some("blob_1"), Some(&valid_sha), Some(1));
        assert!(valid_comm.verify_strict(&pubkey, &expected, issued).is_ok());

        // Partial legacy emission (sha without rev, or rev without sha) fails closed.
        assert!(
            sign_claims(Some("blob_1"), Some(&valid_sha), None)
                .verify_strict(&pubkey, &expected, issued)
                .is_err()
        );
        assert!(
            sign_claims(Some("blob_1"), None, Some(1))
                .verify_strict(&pubkey, &expected, issued)
                .is_err()
        );
        // Zero revision fails closed.
        assert!(
            sign_claims(Some("blob_1"), Some(&valid_sha), Some(0))
                .verify_strict(&pubkey, &expected, issued)
                .is_err()
        );
        // Empty current_blob_id fails closed.
        assert!(
            sign_claims(Some(""), None, None)
                .verify_strict(&pubkey, &expected, issued)
                .is_err()
        );
        // Uppercase / malformed hex fails closed.
        assert!(
            sign_claims(Some("blob_1"), Some(&"AB".repeat(32)), Some(1))
                .verify_strict(&pubkey, &expected, issued)
                .is_err()
        );

        // Response consistency check rejects MITM stripping of commitment fields from response.
        let stripped_resp = KeyEnvelopeAccessResponseDto {
            workspace_id: "ws_test".to_owned(),
            resource_id: "res_doc_01".to_owned(),
            current_blob_id: "blob_1".to_owned(),
            current_key_version: 1,
            user_id: "usr_alice".to_owned(),
            device_id: "dev_alice_01".to_owned(),
            totp_verified: true,
            totp_verified_at: issued,
            envelopes: Vec::new(),
            workspace_wrapped_dek: None,
            current_wk_version: Some(1),
            wkek_epoch_status: Some("active".to_owned()),
            wkek_stale_reason: None,
            wkek_stale_since: None,
            capability_claim: valid_comm,
            active_recipient_user_ids: Vec::new(),
            all_active_envelopes_pq_hybrid: Some(true),
            wkek_commitment: None,
            current_blob_sha256_hex: None,
            prev_blob_sha256_hex: None,
            current_revision: None,
            commitment_signature_algorithm: None,
            commitment_authority_seq: None,
            commitment_signer_user_id: None,
            commitment_signer_root_generation: None,
            commitment_signer_roster_seq: None,
            commitment_signer_device_id: None,
            commitment_signature_b64: None,
            commitment_pq_signature_b64: None,
        };
        let err = stripped_resp
            .verify_capability_freshness_consistency()
            .unwrap_err();
        assert!(err.has_error_code(crate::error::ERR_BLOB_ROLLBACK_DETECTED));
    }
}
