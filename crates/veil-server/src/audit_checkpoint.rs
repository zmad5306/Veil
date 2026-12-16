//! Two-phase persist-then-anchor external audit-log checkpointing (ADR-005 §3.5.4).
//!
//! # Two-Phase Architecture
//! - **Phase A (Locked, Zero External I/O):** Inside `AUDIT_LOG_ADVISORY_LOCK_KEY` (or the single
//!   `InMemoryAuditStore` write lock), captures the current `audit_log` head, truncates `now` via
//!   [`truncate_to_micros`], signs a [`SignedAuditCheckpoint`] using a dedicated
//!   [`Ed25519SigningKey`] inside [`SecretBuffer`] (with active stack-frame scrubbing), and inserts
//!   the row into `audit_log_checkpoints` with `external_anchor_uri = NULL`.
//! - **Phase B (Unlocked Outbox Flusher):** Strictly outside the database advisory lock, reads
//!   unanchored checkpoints (`WHERE external_anchor_uri IS NULL ORDER BY checkpoint_id ASC`),
//!   anchors them via a pluggable [`AuditCheckpointSink`] (S3 Object Lock WORM with `If-None-Match: *`
//!   and constant-time `412 Precondition Failed` crash recovery, or transparency witness webhook),
//!   and idempotently persists `(external_anchor_uri, external_anchor_receipt)`.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, TimeDelta, Utc};
use reqwest::Method;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HOST, HeaderName, HeaderValue, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::sync::{Mutex, Notify, watch};
use veil_core::crypto::{
    AUDIT_CHECKPOINT_FORMAT_VERSION, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN,
    Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, MemoryLockPolicy, SecretBuffer,
    SignedAuditCheckpoint, SigningAlgorithm, UnsignedAuditCheckpoint, sign_audit_checkpoint,
    verify_audit_checkpoint, verify_audit_checkpoint_transition,
};
use zeroize::Zeroizing;

use crate::audit::{
    AuditLogEntry, GENESIS_AUDIT_HASH, truncate_to_micros, verify_audit_chain_segment,
};
use crate::config::{
    AuditCheckpointS3Config, AuditCheckpointWitnessConfig, ServerConfig, is_loopback_url_host,
    sanitize_url_without_query_or_fragment,
};
use crate::error::ServerError;
use crate::secret::SecretString;
use crate::store::{AuditStore, Clock};

/// Machine-readable error code emitted on audit-log rollback or chain integrity failure.
pub const AUDIT_ROLLBACK_DETECTED_CODE: &str = "AUDIT_ROLLBACK_DETECTED";

/// Machine-readable critical alert code emitted when a pre-existing WORM S3 checkpoint object
/// on `412 Precondition Failed` does not match the local DB checkpoint's hash and signature.
pub const AUDIT_ANCHOR_CONFLICT_CODE: &str = "AUDIT_ANCHOR_CONFLICT";

/// Machine-readable HTTP `503` code emitted when fail-closed external anchoring grace window expires.
pub const AUDIT_ANCHORING_UNAVAILABLE_CODE: &str = "AUDIT_ANCHORING_UNAVAILABLE";

/// Default maximum `audit_log` entries returned per `GET /v1/admin/audit-log/checkpoint` page.
pub const DEFAULT_AUDIT_CHECKPOINT_ENTRIES_LIMIT: u32 = 1_000;

/// Hard maximum `audit_log` entries returned per `GET /v1/admin/audit-log/checkpoint` page.
pub const MAX_AUDIT_CHECKPOINT_ENTRIES_LIMIT: u32 = 5_000;

/// Default maximum `audit_log_checkpoints` rows returned per `GET /v1/admin/audit-log/checkpoint` page.
pub const DEFAULT_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT: u32 = 1_000;

/// Hard maximum `audit_log_checkpoints` rows returned per `GET /v1/admin/audit-log/checkpoint` page.
pub const MAX_AUDIT_CHECKPOINT_CHECKPOINTS_LIMIT: u32 = 5_000;

const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const SIGV4_SERVICE: &str = "s3";
const SIGV4_TERMINATOR: &str = "aws4_request";
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const SINK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SINK_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_S3_CHECKPOINT_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_WITNESS_RECEIPT_BYTES: usize = 64 * 1024;
const MAX_ETAG_LEN: usize = 256;
const OUTBOX_BATCH_LIMIT: usize = 64;
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_millis(250);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Domain Records, Wire DTOs & Snapshot Structures
// ---------------------------------------------------------------------------

/// Persisted `audit_log_checkpoints` row mirrored identically across PostgreSQL and `InMemory` stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpointRecord {
    /// Strictly monotonic 1-based checkpoint identifier (`COALESCE(MAX(checkpoint_id), 0) + 1`).
    pub checkpoint_id: u64,
    /// `audit_log.seq` snapshot head (`>= 1`).
    pub head_seq: i64,
    /// `audit_log.entry_hash` at `head_seq`.
    pub head_entry_hash: [u8; 32],
    /// `[0u8; 32]` iff `checkpoint_id == 1`, otherwise previous checkpoint's `checkpoint_hash`.
    pub prev_checkpoint_hash: [u8; 32],
    /// Domain-separated `SHA-256(b"veil-v1-audit-checkpoint-hash\0" || canonical_transcript)`.
    pub checkpoint_hash: [u8; 32],
    /// Dedicated checkpoint signing key identifier.
    pub signer_key_id: String,
    /// Signature algorithm (`Ed25519` in Phase 1; reserved `Ed25519MlDsa65` for Phase 2).
    pub signature_algorithm: SigningAlgorithm,
    /// RFC 8032 Ed25519 signature bytes over the canonical binary transcript.
    pub signature: [u8; ED25519_SIGNATURE_LEN],
    /// Reserved Phase-2 ML-DSA-65 signature bytes (`None` for Ed25519).
    pub pq_signature: Option<Vec<u8>>,
    /// External WORM or witness URI once Phase B anchoring completes (`None` while unanchored).
    pub external_anchor_uri: Option<String>,
    /// External sink receipt metadata once Phase B anchoring completes (`None` while unanchored).
    pub external_anchor_receipt: Option<String>,
    /// Microsecond-truncated UTC capture timestamp (matching PostgreSQL `TIMESTAMPTZ`).
    pub captured_at: DateTime<Utc>,
}

impl AuditCheckpointRecord {
    /// Converts this database row into a verifiable [`SignedAuditCheckpoint`].
    #[must_use]
    pub fn to_signed_audit_checkpoint(&self) -> SignedAuditCheckpoint {
        let signature = Ed25519Signature::from_bytes(self.signature);
        SignedAuditCheckpoint {
            format_version: AUDIT_CHECKPOINT_FORMAT_VERSION,
            signature_algorithm: self.signature_algorithm,
            checkpoint_id: self.checkpoint_id,
            head_seq: self.head_seq,
            head_entry_hash: self.head_entry_hash,
            prev_checkpoint_hash: self.prev_checkpoint_hash,
            captured_at_micros: truncate_to_micros(self.captured_at).timestamp_micros(),
            signer_key_id: self.signer_key_id.clone(),
            checkpoint_hash: self.checkpoint_hash,
            signature,
            pq_signature: self.pq_signature.clone(),
        }
    }

    /// Converts this database row into its HTTP JSON wire DTO.
    #[must_use]
    pub fn to_dto(&self) -> AuditCheckpointDto {
        let captured_at = truncate_to_micros(self.captured_at);
        AuditCheckpointDto {
            format_version: AUDIT_CHECKPOINT_FORMAT_VERSION,
            signature_algorithm: self.signature_algorithm.as_str().to_owned(),
            checkpoint_id: self.checkpoint_id,
            head_seq: self.head_seq,
            head_entry_hash_hex: hex::encode(self.head_entry_hash),
            prev_checkpoint_hash_hex: hex::encode(self.prev_checkpoint_hash),
            checkpoint_hash_hex: hex::encode(self.checkpoint_hash),
            captured_at,
            captured_at_micros: captured_at.timestamp_micros(),
            signer_key_id: self.signer_key_id.clone(),
            signature_b64: BASE64_STANDARD.encode(self.signature),
            pq_signature_b64: self
                .pq_signature
                .as_ref()
                .map(|bytes| BASE64_STANDARD.encode(bytes)),
            external_anchor_uri: self.external_anchor_uri.clone(),
            external_anchor_receipt: self.external_anchor_receipt.clone(),
        }
    }
}

/// Wire JSON DTO for a signed audit-log checkpoint returned by `GET /v1/admin/audit-log/checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointDto {
    /// Canonical transcript format version (`1`).
    pub format_version: u16,
    /// Lowercase signature algorithm identifier (`"ed25519"` or `"ed25519-mldsa65"`).
    pub signature_algorithm: String,
    /// Strictly monotonic 1-based checkpoint sequence number.
    pub checkpoint_id: u64,
    /// `audit_log.seq` head covered by this checkpoint (`>= 1`).
    pub head_seq: i64,
    /// 64-character lowercase hex SHA-256 `entry_hash` at `head_seq`.
    pub head_entry_hash_hex: String,
    /// 64-character lowercase hex `prev_checkpoint_hash` (`00..00` for `checkpoint_id == 1`).
    pub prev_checkpoint_hash_hex: String,
    /// 64-character lowercase hex domain-separated `checkpoint_hash`.
    pub checkpoint_hash_hex: String,
    /// Microsecond-precision UTC capture timestamp.
    pub captured_at: DateTime<Utc>,
    /// Exact integer UTC Unix microseconds signed in the canonical binary transcript.
    pub captured_at_micros: i64,
    /// Key identifier of the dedicated audit checkpoint signing key.
    pub signer_key_id: String,
    /// Standard Base64-encoded 64-byte Ed25519 signature over the canonical transcript.
    pub signature_b64: String,
    /// Optional Phase-2 ML-DSA-65 signature (Base64; omitted in Phase 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_b64: Option<String>,
    /// Optional external WORM/witness URI once anchored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_anchor_uri: Option<String>,
    /// Optional external anchor receipt metadata once anchored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_anchor_receipt: Option<String>,
}

impl AuditCheckpointDto {
    /// Losslessly decodes and validates this HTTP wire DTO into a [`SignedAuditCheckpoint`].
    pub fn to_signed_audit_checkpoint(
        &self,
    ) -> Result<SignedAuditCheckpoint, AuditRollbackDetected> {
        if self.format_version != AUDIT_CHECKPOINT_FORMAT_VERSION {
            return Err(AuditRollbackDetected::new(format!(
                "unsupported audit checkpoint format_version {} at checkpoint_id {}",
                self.format_version, self.checkpoint_id
            )));
        }
        let signature_algorithm = SigningAlgorithm::from_str_name(&self.signature_algorithm)
            .map_err(|err| {
                AuditRollbackDetected::new(format!(
                    "invalid signature_algorithm `{}` at checkpoint_id {}: {err}",
                    self.signature_algorithm, self.checkpoint_id
                ))
            })?;
        let captured_micros = truncate_to_micros(self.captured_at).timestamp_micros();
        if captured_micros != self.captured_at_micros {
            return Err(AuditRollbackDetected::new(format!(
                "captured_at ({captured_micros}) does not match captured_at_micros ({}) at checkpoint_id {}",
                self.captured_at_micros, self.checkpoint_id
            )));
        }
        let head_entry_hash = decode_hex_32(&self.head_entry_hash_hex, "head_entry_hash_hex")?;
        let prev_checkpoint_hash =
            decode_hex_32(&self.prev_checkpoint_hash_hex, "prev_checkpoint_hash_hex")?;
        let checkpoint_hash = decode_hex_32(&self.checkpoint_hash_hex, "checkpoint_hash_hex")?;
        let sig_bytes = BASE64_STANDARD.decode(&self.signature_b64).map_err(|err| {
            AuditRollbackDetected::new(format!(
                "invalid signature_b64 at checkpoint_id {}: {err}",
                self.checkpoint_id
            ))
        })?;
        let signature = Ed25519Signature::try_from_slice(&sig_bytes).map_err(|err| {
            AuditRollbackDetected::new(format!(
                "invalid Ed25519 signature bytes at checkpoint_id {}: {err}",
                self.checkpoint_id
            ))
        })?;
        let pq_signature = self
            .pq_signature_b64
            .as_deref()
            .map(|raw| {
                BASE64_STANDARD.decode(raw).map_err(|err| {
                    AuditRollbackDetected::new(format!(
                        "invalid pq_signature_b64 at checkpoint_id {}: {err}",
                        self.checkpoint_id
                    ))
                })
            })
            .transpose()?;

        Ok(SignedAuditCheckpoint {
            format_version: self.format_version,
            signature_algorithm,
            checkpoint_id: self.checkpoint_id,
            head_seq: self.head_seq,
            head_entry_hash,
            prev_checkpoint_hash,
            captured_at_micros: self.captured_at_micros,
            signer_key_id: self.signer_key_id.clone(),
            checkpoint_hash,
            signature,
            pq_signature,
        })
    }
}

/// Atomic snapshot returned by [`AuditStore::read_audit_checkpoint_snapshot`] inside a single
/// PostgreSQL `REPEATABLE READ READ ONLY` transaction (or single `InMemoryAuditStore` read guard).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpointSnapshot {
    /// Current `audit_log` head sequence (`0` when `audit_log` is empty).
    pub head_seq: i64,
    /// Latest persisted checkpoint row (`None` if no checkpoints have been captured yet).
    pub latest_checkpoint: Option<AuditCheckpointRecord>,
    /// Checkpoint row matching `anchor_checkpoint_id` if requested and present.
    pub anchor_checkpoint: Option<AuditCheckpointRecord>,
    /// `audit_log.entry_hash` at `anchor_checkpoint.head_seq` (or at `since_seq` when
    /// `anchor_checkpoint_id` was omitted and `0 < since_seq <= head_seq`).
    pub anchor_head_entry_hash: Option<[u8; 32]>,
    /// Ordered checkpoint chain slice (`checkpoint_id ASC`).
    pub checkpoints: Vec<AuditCheckpointRecord>,
    /// Ordered audit entries strictly after `since_seq` (`seq > since_seq ORDER BY seq ASC`).
    pub chain_entries_segment: Vec<AuditLogEntry>,
    /// Whether additional `audit_log` entries exist beyond this page.
    pub has_more_entries: bool,
    /// Whether additional `audit_log_checkpoints` rows exist beyond this page.
    pub has_more_checkpoints: bool,
    /// Boundary `audit_log.entry_hash` at `seq == since_seq` when `0 < since_seq <= head_seq`,
    /// used by the HTTP handler to execute [`verify_audit_chain_segment`].
    pub segment_boundary_prev_hash: Option<[u8; 32]>,
}

/// HTTP `200 OK` JSON response returned by `GET /v1/admin/audit-log/checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointSnapshotResponse {
    /// Standard Base64-encoded 32-byte Ed25519 verifying key of the audit checkpoint signer.
    pub checkpoint_verifying_key_b64: String,
    /// Configured key identifier of the dedicated audit checkpoint signer.
    pub signer_key_id: String,
    /// Current `audit_log` head sequence (`0` when `audit_log` is empty).
    pub head_seq: i64,
    /// Latest signed audit checkpoint (`None` before first checkpoint capture).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_checkpoint: Option<AuditCheckpointDto>,
    /// Requested anchor checkpoint (`None` if omitted or absent due to DB rollback/truncation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_checkpoint: Option<AuditCheckpointDto>,
    /// 64-character lowercase hex `audit_log.entry_hash` at the anchor head sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_head_entry_hash_hex: Option<String>,
    /// Ordered signed checkpoints (`checkpoint_id ASC`).
    pub checkpoints: Vec<AuditCheckpointDto>,
    /// Ordered audit entries strictly after `since_seq` (`seq > since_seq ORDER BY seq ASC`).
    pub chain_entries_segment: Vec<AuditLogEntry>,
    /// Whether additional `audit_log` entries exist beyond this page.
    #[serde(default)]
    pub has_more_entries: bool,
    /// Whether additional `audit_log_checkpoints` rows exist beyond this page.
    #[serde(default)]
    pub has_more_checkpoints: bool,
}

// ---------------------------------------------------------------------------
// Dedicated Audit Checkpoint Ed25519 Signer (SecretBuffer + scrub_stack_frame)
// ---------------------------------------------------------------------------

/// Dedicated Ed25519 signer for [`SignedAuditCheckpoint`] records, strictly separate from
/// [`crate::capability::CapabilitySigner`].
pub struct AuditCheckpointSigner {
    signing_key: Ed25519SigningKey,
    verifying_key: Ed25519VerifyingKey,
    key_id: String,
}

impl fmt::Debug for AuditCheckpointSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditCheckpointSigner")
            .field("key_id", &self.key_id)
            .field("verifying_key_b64", &self.verifying_key_b64())
            .finish_non_exhaustive()
    }
}

impl AuditCheckpointSigner {
    /// Constructs the dedicated signer from [`ServerConfig`].
    ///
    /// Loads `audit_checkpoint_signing_key` into swap-pinned [`SecretBuffer`] memory when
    /// configured, or generates a fresh ephemeral [`Ed25519SigningKey`] when unset.
    pub fn from_config(config: &ServerConfig) -> Result<Self, ServerError> {
        let signing_key = if let Some(seed) = &config.audit_checkpoint_signing_key {
            let buffer =
                SecretBuffer::with_policy(seed.expose_bytes(), MemoryLockPolicy::BestEffort)
                    .map_err(|err| {
                        ServerError::Internal(format!(
                            "failed to allocate SecretBuffer for audit checkpoint key: {err}"
                        ))
                    })?;
            Ed25519SigningKey::from_secret_buffer(buffer).map_err(|err| {
                ServerError::Internal(format!(
                    "failed to initialize audit checkpoint signing key: {err}"
                ))
            })?
        } else {
            Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).map_err(|err| {
                ServerError::Internal(format!(
                    "failed to generate ephemeral audit checkpoint signing key: {err}"
                ))
            })?
        };

        let verifying_key = signing_key.verifying_key().map_err(|err| {
            ServerError::Internal(format!(
                "failed to derive audit checkpoint verifying key: {err}"
            ))
        })?;

        Ok(Self {
            signing_key,
            verifying_key,
            key_id: config.audit_checkpoint_key_id.clone(),
        })
    }

    /// Returns the configured key identifier bound into every signed checkpoint.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the Ed25519 public verifying key.
    #[must_use]
    pub const fn verifying_key(&self) -> &Ed25519VerifyingKey {
        &self.verifying_key
    }

    /// Returns the standard Base64-encoded 32-byte Ed25519 verifying key.
    #[must_use]
    pub fn verifying_key_b64(&self) -> String {
        BASE64_STANDARD.encode(self.verifying_key.as_bytes())
    }

    /// Signs a new [`AuditCheckpointRecord`] purely in memory (zero I/O) using
    /// `veil_core::crypto::sign_audit_checkpoint` (which binds `truncate_to_micros(captured_at)`
    /// and scrubs stack frames).
    pub fn sign_checkpoint(
        &self,
        checkpoint_id: u64,
        head_seq: i64,
        head_entry_hash: [u8; 32],
        prev_checkpoint_hash: [u8; 32],
        captured_at: DateTime<Utc>,
    ) -> Result<AuditCheckpointRecord, ServerError> {
        let normalized_ts = truncate_to_micros(captured_at);
        let unsigned = UnsignedAuditCheckpoint {
            checkpoint_id,
            head_seq,
            head_entry_hash,
            prev_checkpoint_hash,
            captured_at_micros: normalized_ts.timestamp_micros(),
            signer_key_id: self.key_id.clone(),
        };
        let signed = sign_audit_checkpoint(unsigned, &self.signing_key).map_err(|err| {
            ServerError::Internal(format!(
                "failed to sign audit checkpoint {checkpoint_id}: {err}"
            ))
        })?;

        Ok(AuditCheckpointRecord {
            checkpoint_id: signed.checkpoint_id,
            head_seq: signed.head_seq,
            head_entry_hash: signed.head_entry_hash,
            prev_checkpoint_hash: signed.prev_checkpoint_hash,
            checkpoint_hash: signed.checkpoint_hash,
            signer_key_id: signed.signer_key_id,
            signature_algorithm: signed.signature_algorithm,
            signature: *signed.signature.as_bytes(),
            pq_signature: signed.pq_signature,
            external_anchor_uri: None,
            external_anchor_receipt: None,
            captured_at: normalized_ts,
        })
    }
}

// ---------------------------------------------------------------------------
// Pluggable External Sink Trait, S3 Object Lock WORM & Witness Webhook Sinks
// ---------------------------------------------------------------------------

/// External anchor location and tamper-evident receipt returned by [`AuditCheckpointSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpointAnchorReceipt {
    /// Canonical URI of the anchored checkpoint (e.g. `s3://bucket/audit-checkpoints/ckpt_00000000000000000001.json`).
    pub external_anchor_uri: String,
    /// Structured receipt text (`ETag` / witness acknowledgement) persisted in `audit_log_checkpoints`.
    pub external_anchor_receipt: String,
}

/// Error returned when anchoring a [`SignedAuditCheckpoint`] to an external sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditCheckpointAnchorError {
    /// Critical integrity conflict (e.g. `412 Precondition Failed` on S3 where the pre-existing
    /// object's `checkpoint_hash` or `signature` disagrees with the local DB row).
    /// Callers MUST refuse to mark the DB row anchored!
    Conflict {
        /// Stable critical alert code (`AUDIT_ANCHOR_CONFLICT`).
        code: &'static str,
        /// Safe diagnostic description (zero credentials).
        message: String,
    },
    /// Transient transport, HTTP 5xx, timeout, or sink availability failure (safe to retry).
    Unavailable(String),
    /// Serialization or local request-construction failure.
    Serialization(String),
}

impl fmt::Display for AuditCheckpointAnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict { code, message } => write!(f, "{code}: {message}"),
            Self::Unavailable(detail) => write!(f, "audit checkpoint sink unavailable: {detail}"),
            Self::Serialization(detail) => {
                write!(f, "audit checkpoint sink serialization error: {detail}")
            }
        }
    }
}

impl std::error::Error for AuditCheckpointAnchorError {}

/// Pluggable external durability sink for Phase B audit checkpoint anchoring (ADR-005 §3.5.4).
#[async_trait]
pub trait AuditCheckpointSink: Send + Sync + fmt::Debug {
    /// Persists a [`SignedAuditCheckpoint`] to an independent external WORM store or witness.
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedAuditCheckpoint,
    ) -> Result<AuditCheckpointAnchorReceipt, AuditCheckpointAnchorError>;
}

/// Pure-Rust AWS `SigV4` S3 Object Lock WORM sink with idempotent `412 Precondition Failed`
/// constant-time hash + signature crash recovery.
pub struct S3ObjectLockAuditCheckpointSink {
    config: AuditCheckpointS3Config,
    endpoint_url: reqwest::Url,
    client: reqwest::Client,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for S3ObjectLockAuditCheckpointSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3ObjectLockAuditCheckpointSink")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl S3ObjectLockAuditCheckpointSink {
    /// Constructs a validated S3 Object Lock WORM sink using `reqwest` with redirects disabled.
    pub fn new(
        config: AuditCheckpointS3Config,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let endpoint_url = reqwest::Url::parse(&config.endpoint).map_err(|err| {
            ServerError::Internal(format!("invalid S3 audit checkpoint endpoint URL: {err}"))
        })?;
        let is_https = match endpoint_url.scheme() {
            "https" => true,
            "http" if is_loopback_url_host(&endpoint_url) => false,
            _ => {
                return Err(ServerError::Internal(
                    "S3 audit checkpoint endpoint must use https:// (or http:// strictly on loopback)"
                        .to_owned(),
                ));
            }
        };
        let client = reqwest::Client::builder()
            .connect_timeout(SINK_CONNECT_TIMEOUT)
            .timeout(SINK_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(is_https)
            .build()
            .map_err(|err| {
                ServerError::Internal(format!(
                    "failed to build S3 audit checkpoint HTTP client: {err}"
                ))
            })?;

        Ok(Self {
            config,
            endpoint_url,
            client,
            clock,
        })
    }

    /// Canonical S3 object key for a given `checkpoint_id`:
    /// `audit-checkpoints/ckpt_<checkpoint_id:020>.json`.
    #[must_use]
    pub fn object_key(checkpoint_id: u64) -> String {
        format!("audit-checkpoints/ckpt_{checkpoint_id:020}.json")
    }

    #[allow(clippy::too_many_lines)]
    async fn verify_preexisting_412(
        &self,
        target: &S3RequestTarget,
        object_key: &str,
        expected: &SignedAuditCheckpoint,
        now: DateTime<Utc>,
    ) -> Result<AuditCheckpointAnchorReceipt, AuditCheckpointAnchorError> {
        let signed_headers = sign_sigv4_request(
            &Method::GET,
            &target.canonical_uri,
            &target.canonical_query,
            &target.host_header,
            EMPTY_SHA256_HEX,
            &[],
            &self.config.access_key_id,
            &self.config.secret_access_key,
            &self.config.region,
            now,
        )?;

        let mut req = self.client.get(&target.full_url);
        for (name, val) in signed_headers {
            req = req.header(name, val);
        }

        let resp = req.send().await.map_err(|err| {
            let safe_err = err.without_url();
            tracing::warn!(
                checkpoint_id = expected.checkpoint_id,
                error = %safe_err,
                "transient transport error fetching pre-existing S3 audit checkpoint after 412 Precondition Failed"
            );
            AuditCheckpointAnchorError::Unavailable(format!(
                "failed to retrieve existing S3 object after 412 for checkpoint {}: {safe_err}",
                expected.checkpoint_id
            ))
        })?;

        let status = resp.status();
        if status != reqwest::StatusCode::OK {
            if is_transient_s3_get_status(status) {
                tracing::warn!(
                    checkpoint_id = expected.checkpoint_id,
                    http_status = status.as_u16(),
                    "transient HTTP status retrieving pre-existing S3 audit checkpoint after 412"
                );
                return Err(AuditCheckpointAnchorError::Unavailable(format!(
                    "S3 GET after 412 returned transient HTTP {} for checkpoint {}",
                    status.as_u16(),
                    expected.checkpoint_id
                )));
            }
            tracing::error!(
                code = AUDIT_ANCHOR_CONFLICT_CODE,
                checkpoint_id = expected.checkpoint_id,
                http_status = status.as_u16(),
                "definitive non-OK HTTP status retrieving pre-existing S3 audit checkpoint after 412"
            );
            return Err(AuditCheckpointAnchorError::Conflict {
                code: AUDIT_ANCHOR_CONFLICT_CODE,
                message: format!(
                    "S3 GET after 412 returned HTTP {} for checkpoint {}",
                    status.as_u16(),
                    expected.checkpoint_id
                ),
            });
        }

        let etag = extract_bounded_etag(resp.headers());
        let body = read_bounded_response_bytes(resp, MAX_S3_CHECKPOINT_RESPONSE_BYTES)
            .await
            .map_err(|err| match err {
                BoundedReadError::Transport(detail) => {
                    tracing::warn!(
                        checkpoint_id = expected.checkpoint_id,
                        detail = %detail,
                        "transient transport error reading pre-existing S3 audit checkpoint body after 412"
                    );
                    AuditCheckpointAnchorError::Unavailable(detail)
                }
                BoundedReadError::TooLarge(detail) => {
                    tracing::error!(
                        code = AUDIT_ANCHOR_CONFLICT_CODE,
                        checkpoint_id = expected.checkpoint_id,
                        detail = %detail,
                        "oversized pre-existing S3 audit checkpoint body after 412"
                    );
                    AuditCheckpointAnchorError::Conflict {
                        code: AUDIT_ANCHOR_CONFLICT_CODE,
                        message: detail,
                    }
                }
            })?;

        let existing: SignedAuditCheckpoint = serde_json::from_slice(&body).map_err(|err| {
            tracing::error!(
                code = AUDIT_ANCHOR_CONFLICT_CODE,
                checkpoint_id = expected.checkpoint_id,
                error = %err,
                "pre-existing S3 audit checkpoint after 412 failed JSON deserialization"
            );
            AuditCheckpointAnchorError::Conflict {
                code: AUDIT_ANCHOR_CONFLICT_CODE,
                message: format!(
                    "existing S3 object for checkpoint {} is not a valid SignedAuditCheckpoint: {err}",
                    expected.checkpoint_id
                ),
            }
        })?;

        let fields_match = checkpoints_equal_ct(&existing, expected);
        let computed_hash_matches = existing
            .compute_hash()
            .is_ok_and(|h| bool::from(h.ct_eq(&expected.checkpoint_hash)));

        if !(fields_match && computed_hash_matches) {
            tracing::error!(
                code = AUDIT_ANCHOR_CONFLICT_CODE,
                checkpoint_id = expected.checkpoint_id,
                fields_match,
                computed_hash_matches,
                "AUDIT_ANCHOR_CONFLICT: pre-existing S3 WORM audit checkpoint does not match local DB checkpoint"
            );
            return Err(AuditCheckpointAnchorError::Conflict {
                code: AUDIT_ANCHOR_CONFLICT_CODE,
                message: format!(
                    "existing WORM S3 checkpoint object at checkpoint_id {} does not match local checkpoint fields, computed hash, and signature",
                    expected.checkpoint_id
                ),
            });
        }

        let receipt = serde_json::json!({
            "status": 412,
            "recovered_412": true,
            "etag": etag,
        })
        .to_string();

        Ok(AuditCheckpointAnchorReceipt {
            external_anchor_uri: format!("s3://{}/{object_key}", self.config.bucket),
            external_anchor_receipt: receipt,
        })
    }
}

#[async_trait]
impl AuditCheckpointSink for S3ObjectLockAuditCheckpointSink {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedAuditCheckpoint,
    ) -> Result<AuditCheckpointAnchorReceipt, AuditCheckpointAnchorError> {
        let body = serde_json::to_vec(checkpoint).map_err(|err| {
            AuditCheckpointAnchorError::Serialization(format!(
                "failed to serialize SignedAuditCheckpoint: {err}"
            ))
        })?;
        let body_sha256: [u8; 32] = Sha256::digest(&body).into();
        let payload_sha256_hex = hex::encode(body_sha256);
        let checksum_sha256_b64 = BASE64_STANDARD.encode(body_sha256);

        let object_key = Self::object_key(checkpoint.checkpoint_id);
        let force_path_style =
            resolve_s3_force_path_style(&self.endpoint_url, self.config.force_path_style);
        let target = build_s3_request_target(
            &self.endpoint_url,
            &self.config.bucket,
            force_path_style,
            Some(&object_key),
            &[],
        )?;

        let now = self.clock.now();
        let retain_until_dt = TimeDelta::try_days(i64::from(self.config.retention_days))
            .and_then(|delta| now.checked_add_signed(delta))
            .ok_or_else(|| {
                AuditCheckpointAnchorError::Serialization(
                    "S3 Object Lock retention timestamp overflow".to_owned(),
                )
            })?;
        let retain_until = retain_until_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();

        let extra_headers = vec![
            (CONTENT_TYPE, "application/json".to_owned()),
            (IF_NONE_MATCH, "*".to_owned()),
            (
                HeaderName::from_static("x-amz-checksum-sha256"),
                checksum_sha256_b64,
            ),
            (
                HeaderName::from_static("x-amz-object-lock-mode"),
                self.config.object_lock_mode.as_header_value().to_owned(),
            ),
            (
                HeaderName::from_static("x-amz-object-lock-retain-until-date"),
                retain_until.clone(),
            ),
        ];

        let signed_headers = sign_sigv4_request(
            &Method::PUT,
            &target.canonical_uri,
            &target.canonical_query,
            &target.host_header,
            &payload_sha256_hex,
            &extra_headers,
            &self.config.access_key_id,
            &self.config.secret_access_key,
            &self.config.region,
            now,
        )?;

        let mut req = self.client.put(&target.full_url).body(body);
        for (name, val) in signed_headers {
            req = req.header(name, val);
        }

        let resp = req.send().await.map_err(|err| {
            let safe_err = err.without_url();
            AuditCheckpointAnchorError::Unavailable(format!(
                "S3 PUT failed for checkpoint {}: {safe_err}",
                checkpoint.checkpoint_id
            ))
        })?;

        let status = resp.status();
        if status == reqwest::StatusCode::OK || status == reqwest::StatusCode::CREATED {
            let etag = extract_bounded_etag(resp.headers());
            let receipt = serde_json::json!({
                "status": status.as_u16(),
                "etag": etag,
                "object_lock_mode": self.config.object_lock_mode.as_header_value(),
                "retain_until": retain_until,
            })
            .to_string();
            return Ok(AuditCheckpointAnchorReceipt {
                external_anchor_uri: format!("s3://{}/{object_key}", self.config.bucket),
                external_anchor_receipt: receipt,
            });
        }

        if status == reqwest::StatusCode::PRECONDITION_FAILED {
            return self
                .verify_preexisting_412(&target, &object_key, checkpoint, self.clock.now())
                .await;
        }

        Err(AuditCheckpointAnchorError::Unavailable(format!(
            "S3 PUT returned HTTP {} for checkpoint {}",
            status.as_u16(),
            checkpoint.checkpoint_id
        )))
    }
}

fn resolve_s3_force_path_style(endpoint_url: &reqwest::Url, configured: Option<bool>) -> bool {
    if let Some(explicit) = configured {
        return explicit;
    }
    let is_aws_host = endpoint_url.host_str().is_some_and(|host| {
        let lower = host.to_ascii_lowercase();
        lower == "amazonaws.com" || lower.ends_with(".amazonaws.com")
    });
    !is_aws_host
}

/// Transparency witness HTTP webhook sink for external audit checkpoint anchoring.
pub struct WitnessWebhookAuditCheckpointSink {
    config: AuditCheckpointWitnessConfig,
    sanitized_anchor_uri: String,
    client: reqwest::Client,
}

impl fmt::Debug for WitnessWebhookAuditCheckpointSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessWebhookAuditCheckpointSink")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WitnessWebhookAuditCheckpointSink {
    /// Constructs a validated transparency witness webhook sink with redirects disabled.
    pub fn new(config: AuditCheckpointWitnessConfig) -> Result<Self, ServerError> {
        let parsed = reqwest::Url::parse(&config.url).map_err(|_| {
            ServerError::Internal("invalid witness audit checkpoint webhook URL".to_owned())
        })?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ServerError::Internal(
                "witness webhook URL must not contain embedded userinfo credentials".to_owned(),
            ));
        }
        if parsed.query().is_some() {
            return Err(ServerError::Internal(
                "witness webhook URL must not contain query parameters; use VEIL_AUDIT_CHECKPOINT_WITNESS_BEARER_TOKEN for authentication"
                    .to_owned(),
            ));
        }
        if parsed.fragment().is_some() {
            return Err(ServerError::Internal(
                "witness webhook URL must not contain a URL fragment".to_owned(),
            ));
        }
        let is_https = match parsed.scheme() {
            "https" => true,
            "http" if is_loopback_url_host(&parsed) => false,
            _ => {
                return Err(ServerError::Internal(
                    "witness webhook URL must use https:// (or http:// strictly on loopback)"
                        .to_owned(),
                ));
            }
        };
        let sanitized_anchor_uri = sanitize_url_without_query_or_fragment(&config.url);
        let client = reqwest::Client::builder()
            .connect_timeout(SINK_CONNECT_TIMEOUT)
            .timeout(SINK_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(is_https)
            .build()
            .map_err(|err| {
                let safe_err = err.without_url();
                ServerError::Internal(format!(
                    "failed to build witness audit checkpoint HTTP client: {safe_err}"
                ))
            })?;

        Ok(Self {
            config,
            sanitized_anchor_uri,
            client,
        })
    }
}

#[async_trait]
impl AuditCheckpointSink for WitnessWebhookAuditCheckpointSink {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedAuditCheckpoint,
    ) -> Result<AuditCheckpointAnchorReceipt, AuditCheckpointAnchorError> {
        let body = serde_json::to_vec(checkpoint).map_err(|err| {
            AuditCheckpointAnchorError::Serialization(format!(
                "failed to serialize SignedAuditCheckpoint for witness: {err}"
            ))
        })?;

        let mut req = self
            .client
            .post(&self.config.url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(body);

        if let Some(token) = &self.config.bearer_token {
            let header_str = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
            let mut auth_val = HeaderValue::from_str(&header_str).map_err(|_| {
                AuditCheckpointAnchorError::Serialization(
                    "invalid witness Authorization header value".to_owned(),
                )
            })?;
            auth_val.set_sensitive(true);
            req = req.header(AUTHORIZATION, auth_val);
        }

        let resp = req.send().await.map_err(|err| {
            let safe_err = err.without_url();
            AuditCheckpointAnchorError::Unavailable(format!(
                "witness webhook POST failed for checkpoint {}: {safe_err}",
                checkpoint.checkpoint_id
            ))
        })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(AuditCheckpointAnchorError::Unavailable(format!(
                "witness webhook returned HTTP {} for checkpoint {}",
                status.as_u16(),
                checkpoint.checkpoint_id
            )));
        }

        let body_bytes = read_bounded_response_bytes(resp, MAX_WITNESS_RECEIPT_BYTES)
            .await
            .map_err(|err| AuditCheckpointAnchorError::Unavailable(err.into_message()))?;

        let receipt = match String::from_utf8(body_bytes) {
            Ok(text) if !text.trim().is_empty() => text,
            _ => serde_json::json!({ "status": status.as_u16() }).to_string(),
        };

        Ok(AuditCheckpointAnchorReceipt {
            external_anchor_uri: self.sanitized_anchor_uri.clone(),
            external_anchor_receipt: receipt,
        })
    }
}

/// Composite sink that anchors every checkpoint to multiple independent external sinks
/// (e.g. both S3 Object Lock WORM and a transparency witness webhook).
#[derive(Debug)]
pub struct CompositeAuditCheckpointSink {
    sinks: Vec<Arc<dyn AuditCheckpointSink>>,
}

impl CompositeAuditCheckpointSink {
    /// Creates a composite sink that requires every inner sink to succeed before marking anchored.
    #[must_use]
    pub fn new(sinks: Vec<Arc<dyn AuditCheckpointSink>>) -> Self {
        Self { sinks }
    }
}

#[async_trait]
impl AuditCheckpointSink for CompositeAuditCheckpointSink {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedAuditCheckpoint,
    ) -> Result<AuditCheckpointAnchorReceipt, AuditCheckpointAnchorError> {
        let mut uris = Vec::with_capacity(self.sinks.len());
        let mut receipts = Vec::with_capacity(self.sinks.len());
        for sink in &self.sinks {
            let receipt = sink.anchor_checkpoint(checkpoint).await?;
            uris.push(receipt.external_anchor_uri);
            receipts.push(receipt.external_anchor_receipt);
        }
        let combined_uri = if uris.len() == 1 {
            uris.into_iter().next().unwrap_or_default()
        } else {
            serde_json::to_string(&uris).map_err(|err| {
                AuditCheckpointAnchorError::Serialization(format!(
                    "failed to combine composite audit anchor URIs: {err}"
                ))
            })?
        };
        let combined_receipt = serde_json::to_string(&receipts).map_err(|err| {
            AuditCheckpointAnchorError::Serialization(format!(
                "failed to combine composite audit anchor receipts: {err}"
            ))
        })?;
        Ok(AuditCheckpointAnchorReceipt {
            external_anchor_uri: combined_uri,
            external_anchor_receipt: combined_receipt,
        })
    }
}

/// Builds the configured external [`AuditCheckpointSink`] from [`ServerConfig`], if any.
pub fn build_audit_checkpoint_sink_from_config(
    config: &ServerConfig,
    clock: &Arc<dyn Clock>,
) -> Result<Option<Arc<dyn AuditCheckpointSink>>, ServerError> {
    let mut sinks: Vec<Arc<dyn AuditCheckpointSink>> = Vec::new();
    if let Some(s3_cfg) = &config.audit_checkpoint_s3 {
        sinks.push(Arc::new(S3ObjectLockAuditCheckpointSink::new(
            s3_cfg.clone(),
            Arc::clone(clock),
        )?));
    }
    if let Some(witness_cfg) = &config.audit_checkpoint_witness {
        sinks.push(Arc::new(WitnessWebhookAuditCheckpointSink::new(
            witness_cfg.clone(),
        )?));
    }
    match sinks.len() {
        0 => Ok(None),
        1 => Ok(sinks.into_iter().next()),
        _ => Ok(Some(Arc::new(CompositeAuditCheckpointSink::new(sinks)))),
    }
}

// ---------------------------------------------------------------------------
// Coordinator, Background Outbox Worker & Grace-Window Gate
// ---------------------------------------------------------------------------

/// Summary counts returned by [`AuditCheckpointCoordinator::flush_unanchored_checkpoints_once`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AuditCheckpointFlushReport {
    /// Number of unanchored checkpoints attempted during this pass.
    pub attempted: usize,
    /// Number of checkpoints successfully anchored and updated in the DB.
    pub anchored: usize,
    /// Number of critical `AUDIT_ANCHOR_CONFLICT` mismatches (refused to mark anchored).
    pub conflicts: usize,
    /// Number of transient anchoring failures eligible for backoff retry.
    pub failures: usize,
}

/// Coordinates Phase A local checkpoint capture, Phase B unlocked external anchoring,
/// background outbox retries, and fail-closed grace-window enforcement.
pub struct AuditCheckpointCoordinator {
    audit_store: Arc<dyn AuditStore>,
    signer: Arc<AuditCheckpointSigner>,
    clock: Arc<dyn Clock>,
    sink: Option<Arc<dyn AuditCheckpointSink>>,
    interval_events: u64,
    interval_secs: u64,
    fail_closed: bool,
    grace_secs: u64,
    flush_notify: Arc<Notify>,
    flush_lock: Arc<Mutex<()>>,
}

impl fmt::Debug for AuditCheckpointCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditCheckpointCoordinator")
            .field("signer", &self.signer)
            .field("has_external_sink", &self.sink.is_some())
            .field("interval_events", &self.interval_events)
            .field("interval_secs", &self.interval_secs)
            .field("fail_closed", &self.fail_closed)
            .field("grace_secs", &self.grace_secs)
            .finish_non_exhaustive()
    }
}

impl AuditCheckpointCoordinator {
    /// Initializes a coordinator from [`ServerConfig`], [`AuditStore`], and [`Clock`].
    pub fn from_config(
        config: &ServerConfig,
        audit_store: Arc<dyn AuditStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let signer = Arc::new(AuditCheckpointSigner::from_config(config)?);
        let sink = build_audit_checkpoint_sink_from_config(config, &clock)?;
        Ok(Self {
            audit_store,
            signer,
            clock,
            sink,
            interval_events: config.audit_checkpoint_interval_events,
            interval_secs: config.audit_checkpoint_interval_secs,
            fail_closed: config.audit_checkpoint_fail_closed,
            grace_secs: config.audit_checkpoint_grace_secs,
            flush_notify: Arc::new(Notify::new()),
            flush_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Returns a cloned coordinator with its external [`AuditCheckpointSink`] overridden
    /// (preserving the dedicated signer, audit store, clock, and interval/grace settings).
    #[must_use]
    pub fn with_sink(&self, sink: Option<Arc<dyn AuditCheckpointSink>>) -> Self {
        Self {
            audit_store: Arc::clone(&self.audit_store),
            signer: Arc::clone(&self.signer),
            clock: Arc::clone(&self.clock),
            sink,
            interval_events: self.interval_events,
            interval_secs: self.interval_secs,
            fail_closed: self.fail_closed,
            grace_secs: self.grace_secs,
            flush_notify: Arc::new(Notify::new()),
            flush_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Returns the dedicated [`AuditCheckpointSigner`].
    #[must_use]
    pub fn signer(&self) -> &AuditCheckpointSigner {
        &self.signer
    }

    /// Returns `true` when an external WORM/witness sink is attached.
    #[must_use]
    pub fn has_external_sink(&self) -> bool {
        self.sink.is_some()
    }

    /// Returns the configured periodic capture interval in seconds.
    #[must_use]
    pub const fn interval_secs(&self) -> u64 {
        self.interval_secs
    }

    /// Returns the non-blocking flush notification trigger for the background outbox worker.
    #[must_use]
    pub fn flush_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.flush_notify)
    }

    /// Phase A: captures and persists an unanchored [`AuditCheckpointRecord`] inside the audit
    /// store's advisory lock (ZERO external network/disk I/O inside the lock) when `force` is
    /// `true` or when `interval_events` / `interval_secs` thresholds have been reached.
    ///
    /// Cleanly no-ops (`Ok(None)`) when `audit_log` is empty or unchanged since the last checkpoint.
    pub async fn capture_checkpoint_if_needed(
        &self,
        force: bool,
    ) -> Result<Option<AuditCheckpointRecord>, ServerError> {
        let captured = self
            .audit_store
            .persist_audit_checkpoint_if_needed(
                &self.signer,
                self.clock.now(),
                self.interval_events,
                self.interval_secs,
                force,
            )
            .await?;
        if captured.is_some() {
            self.flush_notify.notify_one();
        }
        Ok(captured)
    }

    /// Invoked immediately after an audit entry is appended to evaluate Phase A triggers.
    ///
    /// High-severity events force an immediate Phase A capture (DB-only, zero external I/O),
    /// then wake the background Phase B outbox worker without blocking the HTTP handler.
    pub async fn on_audit_event_appended(
        &self,
        _seq: i64,
        is_high_severity: bool,
    ) -> Result<Option<AuditCheckpointRecord>, ServerError> {
        self.capture_checkpoint_if_needed(is_high_severity).await
    }

    /// Phase B: strictly outside `AUDIT_LOG_ADVISORY_LOCK_KEY`, flushes unanchored checkpoints
    /// in ascending `checkpoint_id` order to the configured [`AuditCheckpointSink`].
    ///
    /// Directly invocable in deterministic unit and integration tests.
    pub async fn flush_unanchored_checkpoints_once(
        &self,
    ) -> Result<AuditCheckpointFlushReport, ServerError> {
        let Some(sink) = &self.sink else {
            return Ok(AuditCheckpointFlushReport::default());
        };

        let _flush_guard = self.flush_lock.lock().await;
        let pending = self
            .audit_store
            .list_unanchored_checkpoints(OUTBOX_BATCH_LIMIT)
            .await?;

        let mut report = AuditCheckpointFlushReport::default();
        for record in pending {
            report.attempted += 1;
            let signed = record.to_signed_audit_checkpoint();

            // [M-1] Fail closed BEFORE uploading to immutable WORM / witness sinks:
            // a compromised DB writer must never be able to poison a 365-day S3 Object Lock slot
            // with a tampered or forged checkpoint row.
            let computed_hash_matches = signed
                .compute_hash()
                .is_ok_and(|computed| bool::from(computed.ct_eq(&signed.checkpoint_hash)));
            let sig_valid = computed_hash_matches
                && verify_audit_checkpoint(&signed, self.signer.verifying_key()).is_ok();
            if !sig_valid {
                tracing::error!(
                    code = AUDIT_ANCHOR_CONFLICT_CODE,
                    checkpoint_id = record.checkpoint_id,
                    "refusing to upload tampered/unverified DB audit checkpoint to external sink"
                );
                report.conflicts += 1;
                break;
            }

            match sink.anchor_checkpoint(&signed).await {
                Ok(receipt) => {
                    let newly_marked = self
                        .audit_store
                        .mark_checkpoint_anchored(
                            record.checkpoint_id,
                            &receipt.external_anchor_uri,
                            &receipt.external_anchor_receipt,
                        )
                        .await?;
                    if newly_marked {
                        report.anchored += 1;
                    }
                }
                Err(AuditCheckpointAnchorError::Conflict { code, message }) => {
                    tracing::error!(
                        code,
                        checkpoint_id = record.checkpoint_id,
                        detail = %message,
                        "critical audit checkpoint anchor conflict; refusing to mark checkpoint anchored"
                    );
                    report.conflicts += 1;
                    break;
                }
                Err(err) => {
                    tracing::warn!(
                        checkpoint_id = record.checkpoint_id,
                        error = %err,
                        "external audit checkpoint anchoring failed; will retry with backoff"
                    );
                    report.failures += 1;
                    break;
                }
            }
        }

        Ok(report)
    }

    /// Enforces the fail-closed anchoring grace window (ADR-005 §3.5.4).
    ///
    /// When `audit_checkpoint_fail_closed == true` AND an external sink is configured AND the
    /// oldest unanchored checkpoint is older than `grace_secs`, returns
    /// `Err(ServerError::ServiceUnavailable { code: "AUDIT_ANCHORING_UNAVAILABLE", .. })`.
    pub async fn ensure_anchoring_within_grace(&self) -> Result<(), ServerError> {
        if !self.fail_closed || self.sink.is_none() {
            return Ok(());
        }
        let Some(oldest_captured_at) = self
            .audit_store
            .oldest_unanchored_checkpoint_captured_at()
            .await?
        else {
            return Ok(());
        };

        let now = truncate_to_micros(self.clock.now());
        let grace = i64::try_from(self.grace_secs)
            .ok()
            .and_then(TimeDelta::try_seconds)
            .unwrap_or(TimeDelta::MAX);
        if now.signed_duration_since(oldest_captured_at) > grace {
            return Err(ServerError::ServiceUnavailable {
                code: AUDIT_ANCHORING_UNAVAILABLE_CODE,
                message: "audit checkpoint external anchoring grace window exceeded; \
                          write mutations are temporarily paused until anchoring recovers"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrainOutcome {
    Drained,
    NeedsRetry,
}

async fn drain_unanchored_batches(
    coordinator: &AuditCheckpointCoordinator,
    shutdown_rx: &watch::Receiver<bool>,
) -> DrainOutcome {
    loop {
        if *shutdown_rx.borrow() {
            return DrainOutcome::Drained;
        }
        match coordinator.flush_unanchored_checkpoints_once().await {
            Ok(report) => {
                if report.failures > 0 || report.conflicts > 0 {
                    return DrainOutcome::NeedsRetry;
                }
                if report.attempted < OUTBOX_BATCH_LIMIT {
                    return DrainOutcome::Drained;
                }
                tokio::task::yield_now().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "audit checkpoint outbox flush failed");
                return DrainOutcome::NeedsRetry;
            }
        }
    }
}

/// Spawns the background audit checkpoint timer & Phase B outbox flusher task.
///
/// Immediately drains any pre-existing unanchored checkpoints on startup (preventing crash-recovery
/// fail-closed stalls), wakes on immediate Phase A notifications, periodic `interval_secs` ticks,
/// and exponential backoff retries when unanchored rows remain, continuously drains backlogs
/// exceeding `OUTBOX_BATCH_LIMIT`, and performs one final best-effort flush when `shutdown_rx`
/// signals `true`.
#[must_use]
pub fn spawn_audit_checkpoint_worker(
    coordinator: Arc<AuditCheckpointCoordinator>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let notify = coordinator.flush_notify();
        let interval_dur = Duration::from_secs(coordinator.interval_secs().max(1));
        let mut interval_timer = tokio::time::interval(interval_dur);
        interval_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate initial tick so periodic capture waits one full interval.
        let _ = interval_timer.tick().await;

        let mut retry_backoff = INITIAL_RETRY_BACKOFF;
        let mut retry_pending = false;

        // Immediately drain any pre-existing unanchored rows persisted prior to restart.
        if !*shutdown_rx.borrow() {
            match drain_unanchored_batches(&coordinator, &shutdown_rx).await {
                DrainOutcome::Drained => {
                    retry_pending = false;
                    retry_backoff = INITIAL_RETRY_BACKOFF;
                }
                DrainOutcome::NeedsRetry => {
                    retry_pending = true;
                    retry_backoff = retry_backoff.saturating_mul(2).min(MAX_RETRY_BACKOFF);
                }
            }
        }

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let trigger_periodic = if retry_pending {
                let retry_sleep = tokio::time::sleep(retry_backoff);
                tokio::pin!(retry_sleep);
                tokio::select! {
                    () = notify.notified() => false,
                    _ = interval_timer.tick() => true,
                    () = &mut retry_sleep => false,
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        false
                    }
                }
            } else {
                tokio::select! {
                    () = notify.notified() => false,
                    _ = interval_timer.tick() => true,
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        false
                    }
                }
            };

            if trigger_periodic
                && let Err(err) = coordinator.capture_checkpoint_if_needed(false).await
            {
                tracing::warn!(error = %err, "periodic audit checkpoint capture failed");
            }

            match drain_unanchored_batches(&coordinator, &shutdown_rx).await {
                DrainOutcome::Drained => {
                    retry_pending = false;
                    retry_backoff = INITIAL_RETRY_BACKOFF;
                }
                DrainOutcome::NeedsRetry => {
                    retry_pending = true;
                    retry_backoff = retry_backoff.saturating_mul(2).min(MAX_RETRY_BACKOFF);
                }
            }
        }

        // Best-effort final flush on graceful shutdown.
        let _ = coordinator.flush_unanchored_checkpoints_once().await;
    })
}

// ---------------------------------------------------------------------------
// Reusable Snapshot & External Anchor Verifier (ADR-005 §3.5.4)
// ---------------------------------------------------------------------------

/// Error raised when an audit checkpoint snapshot violates cryptographic, chain-continuity, or
/// external WORM anchor monotonicity invariants (ADR-005 §3.5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRollbackDetected {
    /// Stable machine-readable error code (`AUDIT_ROLLBACK_DETECTED`).
    pub code: &'static str,
    /// Detailed human-readable reason explaining which invariant failed.
    pub reason: String,
}

impl AuditRollbackDetected {
    /// Creates a new `AuditRollbackDetected` error with the canonical code.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            code: AUDIT_ROLLBACK_DETECTED_CODE,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for AuditRollbackDetected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl std::error::Error for AuditRollbackDetected {}

/// Verifies an [`AuditCheckpointSnapshotResponse`] against a trusted Ed25519 verifying key and
/// an optional externally anchored [`SignedAuditCheckpoint`] (e.g., fetched from S3 Object Lock
/// WORM, a transparency witness, or a local CLI pin).
///
/// Enforces all four ADR-005 §3.5.4 invariants fail-closed:
/// - **(a)** `verify_strict` over every checkpoint signature and `verify_audit_checkpoint_transition`
///   across every consecutive checkpoint link (`prev_checkpoint_hash`, `checkpoint_id = prev + 1`,
///   strictly advancing `head_seq`).
/// - **(b)** `db_latest_checkpoint.checkpoint_id >= ext.checkpoint_id` AND constant-time equality
///   between the DB's `ext.checkpoint_id` record and `ext` (`checkpoint_hash`, `head_entry_hash`,
///   `signature`, `head_seq`).
/// - **(c)** `db_head_seq >= ext.head_seq` AND constant-time equality between
///   `anchor_head_entry_hash_hex` and `ext.head_entry_hash`.
/// - **(d)** Unbroken [`verify_audit_chain_segment`] continuity from `ext.head_seq + 1` anchored
///   at `ext.head_entry_hash` through `db_head_seq`, plus head-hash consistency with checkpoints.
#[allow(clippy::too_many_lines)]
pub fn verify_audit_checkpoint_snapshot_against_anchor(
    snapshot: &AuditCheckpointSnapshotResponse,
    verifying_key: &Ed25519VerifyingKey,
    external_anchor: Option<&SignedAuditCheckpoint>,
) -> Result<(), AuditRollbackDetected> {
    if snapshot.head_seq < 0 {
        return Err(AuditRollbackDetected::new(format!(
            "negative head_seq {} in audit checkpoint snapshot",
            snapshot.head_seq
        )));
    }
    if snapshot.has_more_entries || snapshot.has_more_checkpoints {
        return Err(AuditRollbackDetected::new(
            "incomplete paginated audit checkpoint snapshot; fetch all pages before verifying",
        ));
    }

    // Verify snapshot verifying key matches the caller's trusted verifying key in constant time.
    let snapshot_vk_bytes = BASE64_STANDARD
        .decode(&snapshot.checkpoint_verifying_key_b64)
        .map_err(|err| {
            AuditRollbackDetected::new(format!("invalid checkpoint_verifying_key_b64: {err}"))
        })?;
    if snapshot_vk_bytes.len() != ED25519_PUBLIC_KEY_LEN
        || !bool::from(snapshot_vk_bytes.as_slice().ct_eq(verifying_key.as_bytes()))
    {
        return Err(AuditRollbackDetected::new(
            "snapshot checkpoint_verifying_key_b64 does not match trusted verifying key",
        ));
    }

    // Decode & strictly verify latest_checkpoint (if present).
    let latest_signed = snapshot
        .latest_checkpoint
        .as_ref()
        .map(AuditCheckpointDto::to_signed_audit_checkpoint)
        .transpose()?;
    if let Some(latest) = &latest_signed {
        verify_audit_checkpoint(latest, verifying_key).map_err(|err| {
            AuditRollbackDetected::new(format!(
                "latest_checkpoint {} failed cryptographic verification: {err}",
                latest.checkpoint_id
            ))
        })?;
        if latest.head_seq > snapshot.head_seq {
            return Err(AuditRollbackDetected::new(format!(
                "latest_checkpoint head_seq {} exceeds snapshot head_seq {}",
                latest.head_seq, snapshot.head_seq
            )));
        }
    }

    // Decode & strictly verify every checkpoint in `snapshot.checkpoints` and all chain transitions.
    let mut verified_checkpoints = Vec::with_capacity(snapshot.checkpoints.len());
    for dto in &snapshot.checkpoints {
        let signed = dto.to_signed_audit_checkpoint()?;
        if signed.head_seq > snapshot.head_seq {
            return Err(AuditRollbackDetected::new(format!(
                "checkpoint {} head_seq {} exceeds snapshot head_seq {}",
                signed.checkpoint_id, signed.head_seq, snapshot.head_seq
            )));
        }
        verified_checkpoints.push(signed);
    }

    if let Some(first) = verified_checkpoints.first() {
        verify_audit_checkpoint(first, verifying_key).map_err(|err| {
            AuditRollbackDetected::new(format!(
                "checkpoint {} failed cryptographic verification: {err}",
                first.checkpoint_id
            ))
        })?;
        if first.checkpoint_id == 1 {
            verify_audit_checkpoint_transition(None, first, verifying_key).map_err(|err| {
                AuditRollbackDetected::new(format!(
                    "genesis checkpoint 1 failed transition verification: {err}"
                ))
            })?;
        }
        for pair in verified_checkpoints.windows(2) {
            verify_audit_checkpoint_transition(Some(&pair[0]), &pair[1], verifying_key).map_err(
                |err| {
                    AuditRollbackDetected::new(format!(
                        "checkpoint transition {} -> {} failed verification: {err}",
                        pair[0].checkpoint_id, pair[1].checkpoint_id
                    ))
                },
            )?;
        }
    }

    if latest_signed.is_none() && !verified_checkpoints.is_empty() {
        return Err(AuditRollbackDetected::new(format!(
            "snapshot returned {} checkpoints without a latest_checkpoint",
            verified_checkpoints.len()
        )));
    }

    if let (Some(latest), Some(last_in_list)) = (&latest_signed, verified_checkpoints.last())
        && !checkpoints_equal_ct(latest, last_in_list)
    {
        return Err(AuditRollbackDetected::new(format!(
            "latest_checkpoint (id={}) does not match final checkpoint in chain (id={})",
            latest.checkpoint_id, last_in_list.checkpoint_id
        )));
    }

    // Unconditionally decode & cryptographically verify `snapshot.anchor_checkpoint` whenever
    // present, regardless of whether an `external_anchor` was supplied by the caller.
    let anchor_signed = snapshot
        .anchor_checkpoint
        .as_ref()
        .map(AuditCheckpointDto::to_signed_audit_checkpoint)
        .transpose()?;
    if let Some(anchor) = &anchor_signed {
        verify_audit_checkpoint(anchor, verifying_key).map_err(|err| {
            AuditRollbackDetected::new(format!(
                "anchor_checkpoint {} failed cryptographic verification: {err}",
                anchor.checkpoint_id
            ))
        })?;
        if anchor.head_seq > snapshot.head_seq {
            return Err(AuditRollbackDetected::new(format!(
                "anchor_checkpoint {} head_seq {} exceeds snapshot head_seq {}",
                anchor.checkpoint_id, anchor.head_seq, snapshot.head_seq
            )));
        }
        let latest = latest_signed.as_ref().ok_or_else(|| {
            AuditRollbackDetected::new(format!(
                "snapshot returned anchor_checkpoint {} without a latest_checkpoint",
                anchor.checkpoint_id
            ))
        })?;
        if anchor.checkpoint_id > latest.checkpoint_id {
            return Err(AuditRollbackDetected::new(format!(
                "anchor_checkpoint id {} exceeds latest_checkpoint id {}",
                anchor.checkpoint_id, latest.checkpoint_id
            )));
        }
        if latest.checkpoint_id == anchor.checkpoint_id {
            if !checkpoints_equal_ct(latest, anchor) {
                return Err(AuditRollbackDetected::new(format!(
                    "anchor_checkpoint disagrees with latest_checkpoint at checkpoint_id {}",
                    anchor.checkpoint_id
                )));
            }
        } else if anchor.head_seq >= latest.head_seq {
            return Err(AuditRollbackDetected::new(format!(
                "anchor_checkpoint {} head_seq {} must be strictly less than latest_checkpoint {} head_seq {}",
                anchor.checkpoint_id, anchor.head_seq, latest.checkpoint_id, latest.head_seq
            )));
        }
        if let Some(from_list) = verified_checkpoints
            .iter()
            .find(|cp| cp.checkpoint_id == anchor.checkpoint_id)
            && !checkpoints_equal_ct(from_list, anchor)
        {
            return Err(AuditRollbackDetected::new(format!(
                "anchor_checkpoint disagrees with checkpoints list at checkpoint_id {}",
                anchor.checkpoint_id
            )));
        }
        if let Some(first_in_list) = verified_checkpoints.first()
            && first_in_list.checkpoint_id == anchor.checkpoint_id.saturating_add(1)
        {
            verify_audit_checkpoint_transition(Some(anchor), first_in_list, verifying_key)
                .map_err(|err| {
                    AuditRollbackDetected::new(format!(
                        "checkpoint transition from anchor {} -> {} failed verification: {err}",
                        anchor.checkpoint_id, first_in_list.checkpoint_id
                    ))
                })?;
        }
    }

    // Unconditionally decode `snapshot.anchor_head_entry_hash_hex` whenever present so malformed
    // digests, non-empty hashes on an empty audit log, or hashes contradicting `anchor_checkpoint`
    // always fail closed.
    let decoded_anchor_hash = snapshot
        .anchor_head_entry_hash_hex
        .as_deref()
        .map(|hex_str| decode_hex_32(hex_str, "anchor_head_entry_hash_hex"))
        .transpose()?;
    if let Some(anchor_hash) = decoded_anchor_hash {
        if snapshot.head_seq == 0 {
            return Err(AuditRollbackDetected::new(
                "snapshot with head_seq 0 must not carry anchor_head_entry_hash_hex",
            ));
        }
        if let Some(anchor) = &anchor_signed
            && !bool::from(anchor_hash.ct_eq(&anchor.head_entry_hash))
        {
            return Err(AuditRollbackDetected::new(format!(
                "anchor_head_entry_hash_hex does not match anchor_checkpoint {} head_entry_hash",
                anchor.checkpoint_id
            )));
        }
    }

    // If an external anchor was supplied, enforce all 4 ADR-005 §3.5.4 rollback checks.
    if let Some(ext) = external_anchor {
        verify_audit_checkpoint(ext, verifying_key).map_err(|err| {
            AuditRollbackDetected::new(format!(
                "external anchor checkpoint {} failed cryptographic verification: {err}",
                ext.checkpoint_id
            ))
        })?;

        // (b1) Latest checkpoint must not rewind below or equivocate at external anchor.
        let db_latest = latest_signed.as_ref().ok_or_else(|| {
            AuditRollbackDetected::new(format!(
                "server returned no latest_checkpoint despite external anchor checkpoint_id {}",
                ext.checkpoint_id
            ))
        })?;
        if db_latest.checkpoint_id < ext.checkpoint_id {
            return Err(AuditRollbackDetected::new(format!(
                "audit checkpoint rollback: server latest checkpoint_id {} < external anchor {}",
                db_latest.checkpoint_id, ext.checkpoint_id
            )));
        }
        if db_latest.checkpoint_id == ext.checkpoint_id && !checkpoints_equal_ct(db_latest, ext) {
            return Err(AuditRollbackDetected::new(format!(
                "latest_checkpoint at checkpoint_id {} disagrees with external WORM anchor",
                ext.checkpoint_id
            )));
        }

        // (b2) DB record at ext.checkpoint_id must exist and match ext in constant time.
        let db_anchor_from_list = verified_checkpoints
            .iter()
            .find(|cp| cp.checkpoint_id == ext.checkpoint_id);

        let db_anchor = match (anchor_signed.as_ref(), db_anchor_from_list) {
            (Some(from_field), Some(from_list)) => {
                if !checkpoints_equal_ct(from_field, from_list) {
                    return Err(AuditRollbackDetected::new(format!(
                        "anchor_checkpoint disagrees with checkpoints list at checkpoint_id {}",
                        ext.checkpoint_id
                    )));
                }
                from_field
            }
            (Some(from_field), None) => from_field,
            (None, Some(from_list)) => from_list,
            (None, None) => {
                return Err(AuditRollbackDetected::new(format!(
                    "server snapshot is missing external anchor checkpoint_id {}",
                    ext.checkpoint_id
                )));
            }
        };

        if !checkpoints_equal_ct(db_anchor, ext) {
            return Err(AuditRollbackDetected::new(format!(
                "DB checkpoint {} does not match external WORM anchor (checkpoint_hash/head_entry_hash/signature mismatch)",
                ext.checkpoint_id
            )));
        }

        // (b3) If newer checkpoints exist beyond ext, verify unbroken checkpoint chain continuity.
        if db_latest.checkpoint_id > ext.checkpoint_id {
            let has_ext = verified_checkpoints
                .iter()
                .any(|cp| cp.checkpoint_id == ext.checkpoint_id);
            let ends_at_latest = verified_checkpoints
                .last()
                .is_some_and(|cp| cp.checkpoint_id == db_latest.checkpoint_id);
            if !has_ext || !ends_at_latest {
                return Err(AuditRollbackDetected::new(format!(
                    "incomplete checkpoint chain between external anchor {} and latest checkpoint {}",
                    ext.checkpoint_id, db_latest.checkpoint_id
                )));
            }
        }

        // (c) DB head_seq must not rewind below ext.head_seq and anchor entry hash must match.
        if snapshot.head_seq < ext.head_seq {
            return Err(AuditRollbackDetected::new(format!(
                "audit log truncation: server head_seq {} < external anchor head_seq {}",
                snapshot.head_seq, ext.head_seq
            )));
        }
        let anchor_entry_hash = decoded_anchor_hash.ok_or_else(|| {
            AuditRollbackDetected::new(format!(
                "server snapshot missing anchor_head_entry_hash_hex for external anchor head_seq {}",
                ext.head_seq
            ))
        })?;
        if !bool::from(anchor_entry_hash.ct_eq(&ext.head_entry_hash)) {
            return Err(AuditRollbackDetected::new(format!(
                "audit_log entry_hash at seq {} does not match external anchor head_entry_hash",
                ext.head_seq
            )));
        }

        // (d) Unbroken hash-chain continuity from ext.head_seq + 1 through snapshot.head_seq.
        let start_seq = ext
            .head_seq
            .checked_add(1)
            .ok_or_else(|| AuditRollbackDetected::new("external anchor head_seq overflowed i64"))?;
        verify_audit_chain_segment(
            &snapshot.chain_entries_segment,
            start_seq,
            ext.head_entry_hash,
        )
        .map_err(|violation| {
            AuditRollbackDetected::new(format!(
                "audit chain segment after external anchor seq {} failed verification: {violation}",
                ext.head_seq
            ))
        })?;

        if snapshot.head_seq == ext.head_seq {
            if !snapshot.chain_entries_segment.is_empty() {
                return Err(AuditRollbackDetected::new(
                    "snapshot returned unexpected chain entries when head_seq == external anchor head_seq",
                ));
            }
        } else {
            let last_entry = snapshot.chain_entries_segment.last().ok_or_else(|| {
                AuditRollbackDetected::new(format!(
                    "snapshot missing chain entries between external anchor head_seq {} and head_seq {}",
                    ext.head_seq, snapshot.head_seq
                ))
            })?;
            if last_entry.seq != snapshot.head_seq {
                return Err(AuditRollbackDetected::new(format!(
                    "chain_entries_segment ends at seq {}, expected snapshot head_seq {}",
                    last_entry.seq, snapshot.head_seq
                )));
            }
        }

        // Verify every checkpoint newer than ext matches the verified audit entry hash at its head_seq.
        for cp in verified_checkpoints
            .iter()
            .chain(core::iter::once(db_latest))
            .filter(|cp| cp.head_seq > ext.head_seq)
        {
            let matching_entry = snapshot
                .chain_entries_segment
                .iter()
                .find(|entry| entry.seq == cp.head_seq)
                .ok_or_else(|| {
                    AuditRollbackDetected::new(format!(
                        "checkpoint {} references head_seq {} missing from verified chain segment",
                        cp.checkpoint_id, cp.head_seq
                    ))
                })?;
            if !bool::from(matching_entry.entry_hash.ct_eq(&cp.head_entry_hash)) {
                return Err(AuditRollbackDetected::new(format!(
                    "checkpoint {} head_entry_hash does not match audit_log entry_hash at seq {}",
                    cp.checkpoint_id, cp.head_seq
                )));
            }
        }
    } else if snapshot.head_seq == 0 {
        if !snapshot.chain_entries_segment.is_empty() {
            return Err(AuditRollbackDetected::new(format!(
                "snapshot with head_seq 0 returned {} unexpected chain entries",
                snapshot.chain_entries_segment.len()
            )));
        }
    } else {
        // Unanchored (`external_anchor == None`) with `head_seq > 0`.
        let is_full_genesis_snapshot = anchor_signed.is_none() && decoded_anchor_hash.is_none();
        if is_full_genesis_snapshot {
            if snapshot.chain_entries_segment.is_empty() {
                return Err(AuditRollbackDetected::new(format!(
                    "unanchored snapshot omitted chain_entries_segment while head_seq is {}",
                    snapshot.head_seq
                )));
            }
            if let Some(ref latest) = latest_signed {
                let Some(first_cp) = verified_checkpoints.first() else {
                    return Err(AuditRollbackDetected::new(format!(
                        "unanchored snapshot omitted checkpoints while latest_checkpoint is {}",
                        latest.checkpoint_id
                    )));
                };
                if first_cp.checkpoint_id != 1 {
                    return Err(AuditRollbackDetected::new(format!(
                        "unanchored snapshot checkpoints must start at genesis checkpoint_id 1, got {}",
                        first_cp.checkpoint_id
                    )));
                }
            }
        }

        if snapshot.chain_entries_segment.is_empty() {
            // An empty chain_entries_segment with head_seq > 0 is valid ONLY when an explicit
            // verified anchor_checkpoint proves we are already caught up at snapshot.head_seq
            // (with matching anchor_head_entry_hash_hex).
            match (&anchor_signed, decoded_anchor_hash) {
                (Some(anchor), Some(_)) if anchor.head_seq == snapshot.head_seq => {}
                (Some(anchor), _) if anchor.head_seq < snapshot.head_seq => {
                    return Err(AuditRollbackDetected::new(format!(
                        "snapshot omitted chain_entries_segment between anchor_checkpoint head_seq {} and head_seq {}",
                        anchor.head_seq, snapshot.head_seq
                    )));
                }
                (Some(anchor), None) => {
                    return Err(AuditRollbackDetected::new(format!(
                        "snapshot missing anchor_head_entry_hash_hex for anchor_checkpoint head_seq {}",
                        anchor.head_seq
                    )));
                }
                _ => {
                    return Err(AuditRollbackDetected::new(format!(
                        "unanchored snapshot omitted chain_entries_segment without matching anchor_checkpoint at head_seq {}",
                        snapshot.head_seq
                    )));
                }
            }
        } else {
            let first_entry = &snapshot.chain_entries_segment[0];
            // Audit log sequence numbers are strictly 1-based (`seq >= 1`).
            if first_entry.seq <= 0 {
                return Err(AuditRollbackDetected::new(format!(
                    "chain_entries_segment starts at non-positive seq {}",
                    first_entry.seq
                )));
            }
            if is_full_genesis_snapshot && first_entry.seq != 1 {
                return Err(AuditRollbackDetected::new(format!(
                    "unanchored genesis audit chain segment must start at seq 1, got {}",
                    first_entry.seq
                )));
            }
            let expected_prev_hash = if first_entry.seq == 1 {
                if anchor_signed.is_none() && decoded_anchor_hash.is_some() {
                    return Err(AuditRollbackDetected::new(
                        "unexpected anchor_head_entry_hash_hex when chain_entries_segment starts at genesis seq 1 without anchor_checkpoint",
                    ));
                }
                GENESIS_AUDIT_HASH
            } else if let Some(anchor) = &anchor_signed {
                if anchor.head_seq.checked_add(1) != Some(first_entry.seq) {
                    return Err(AuditRollbackDetected::new(format!(
                        "chain_entries_segment starts at seq {}, expected anchor_checkpoint head_seq + 1 ({})",
                        first_entry.seq,
                        anchor.head_seq.saturating_add(1)
                    )));
                }
                anchor.head_entry_hash
            } else if let Some(anchor_hash) = decoded_anchor_hash {
                anchor_hash
            } else {
                return Err(AuditRollbackDetected::new(format!(
                    "audit chain segment starts at seq {} > 1 without anchor_checkpoint or anchor_head_entry_hash_hex",
                    first_entry.seq
                )));
            };
            verify_audit_chain_segment(
                &snapshot.chain_entries_segment,
                first_entry.seq,
                expected_prev_hash,
            )
            .map_err(|violation| {
                AuditRollbackDetected::new(format!(
                    "audit chain segment failed verification: {violation}"
                ))
            })?;
            let last_entry = snapshot.chain_entries_segment.last().ok_or_else(|| {
                AuditRollbackDetected::new("non-empty chain_entries_segment missing final entry")
            })?;
            if last_entry.seq != snapshot.head_seq {
                return Err(AuditRollbackDetected::new(format!(
                    "chain_entries_segment ends at seq {}, expected head_seq {}",
                    last_entry.seq, snapshot.head_seq
                )));
            }
            for cp in verified_checkpoints
                .iter()
                .chain(latest_signed.iter())
                .chain(anchor_signed.iter())
            {
                if cp.head_seq > snapshot.head_seq {
                    return Err(AuditRollbackDetected::new(format!(
                        "checkpoint {} head_seq {} exceeds snapshot head_seq {}",
                        cp.checkpoint_id, cp.head_seq, snapshot.head_seq
                    )));
                }
                if cp.head_seq >= first_entry.seq && cp.head_seq <= last_entry.seq {
                    let matching_entry = snapshot
                        .chain_entries_segment
                        .iter()
                        .find(|e| e.seq == cp.head_seq)
                        .ok_or_else(|| {
                            AuditRollbackDetected::new(format!(
                                "checkpoint {} references head_seq {} missing from verified chain segment",
                                cp.checkpoint_id, cp.head_seq
                            ))
                        })?;
                    if !bool::from(matching_entry.entry_hash.ct_eq(&cp.head_entry_hash)) {
                        return Err(AuditRollbackDetected::new(format!(
                            "checkpoint {} head_entry_hash mismatches audit_log seq {}",
                            cp.checkpoint_id, cp.head_seq
                        )));
                    }
                }
            }
        }
    }

    Ok(())
}

fn checkpoints_equal_ct(a: &SignedAuditCheckpoint, b: &SignedAuditCheckpoint) -> bool {
    let pq_matches = match (&a.pq_signature, &b.pq_signature) {
        (None, None) => true,
        (Some(x), Some(y)) => x.len() == y.len() && bool::from(x.as_slice().ct_eq(y.as_slice())),
        _ => false,
    };
    a.format_version == b.format_version
        && a.signature_algorithm == b.signature_algorithm
        && a.checkpoint_id == b.checkpoint_id
        && a.head_seq == b.head_seq
        && a.captured_at_micros == b.captured_at_micros
        && a.signer_key_id == b.signer_key_id
        && bool::from(a.head_entry_hash.ct_eq(&b.head_entry_hash))
        && bool::from(a.prev_checkpoint_hash.ct_eq(&b.prev_checkpoint_hash))
        && bool::from(a.checkpoint_hash.ct_eq(&b.checkpoint_hash))
        && bool::from(a.signature.as_bytes().ct_eq(b.signature.as_bytes()))
        && pq_matches
}

fn decode_hex_32(raw: &str, field: &'static str) -> Result<[u8; 32], AuditRollbackDetected> {
    let bytes = hex::decode(raw)
        .map_err(|err| AuditRollbackDetected::new(format!("invalid hex in {field}: {err}")))?;
    bytes
        .try_into()
        .map_err(|_| AuditRollbackDetected::new(format!("{field} must decode to exactly 32 bytes")))
}

// ---------------------------------------------------------------------------
// Pure-Rust AWS SigV4 Request Builder & Signer (Zero Unapproved Crates)
// ---------------------------------------------------------------------------

struct S3RequestTarget {
    full_url: String,
    canonical_uri: String,
    canonical_query: String,
    host_header: String,
}

fn build_s3_request_target(
    endpoint_url: &reqwest::Url,
    bucket: &str,
    force_path_style: bool,
    object_key: Option<&str>,
    query_params: &[(&str, &str)],
) -> Result<S3RequestTarget, AuditCheckpointAnchorError> {
    let scheme = endpoint_url.scheme();
    let base_host = endpoint_url.host_str().ok_or_else(|| {
        AuditCheckpointAnchorError::Serialization("S3 endpoint URL missing host".to_owned())
    })?;

    let effective_host = if force_path_style {
        base_host.to_owned()
    } else {
        format!("{bucket}.{base_host}")
    };

    let default_port = match scheme {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    let port_suffix = match endpoint_url.port() {
        Some(port) if Some(port) != default_port => format!(":{port}"),
        _ => String::new(),
    };
    let host_header = format!("{effective_host}{port_suffix}");

    let base_path = endpoint_url.path().trim_end_matches('/');
    let mut path_segments: Vec<String> = Vec::new();
    if !base_path.is_empty() {
        for seg in base_path.trim_start_matches('/').split('/') {
            if !seg.is_empty() {
                let decoded = percent_decode_bytes(seg);
                path_segments.push(sigv4_uri_encode_bytes(&decoded, true));
            }
        }
    }
    if force_path_style {
        path_segments.push(sigv4_uri_encode(bucket, true));
    }
    if let Some(key) = object_key {
        for seg in key.split('/') {
            path_segments.push(sigv4_uri_encode(seg, true));
        }
    }

    let canonical_uri = if path_segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", path_segments.join("/"))
    };

    let mut encoded_query: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (sigv4_uri_encode(k, true), sigv4_uri_encode(v, true)))
        .collect();
    encoded_query.sort();

    let canonical_query = encoded_query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let full_url = if canonical_query.is_empty() {
        format!("{scheme}://{host_header}{canonical_uri}")
    } else {
        format!("{scheme}://{host_header}{canonical_uri}?{canonical_query}")
    };

    Ok(S3RequestTarget {
        full_url,
        canonical_uri,
        canonical_query,
        host_header,
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_sigv4_request(
    method: &Method,
    canonical_uri: &str,
    canonical_query: &str,
    host_header: &str,
    payload_sha256_hex: &str,
    extra_headers: &[(HeaderName, String)],
    access_key_id: &SecretString,
    secret_access_key: &SecretString,
    region: &str,
    timestamp: DateTime<Utc>,
) -> Result<Vec<(HeaderName, HeaderValue)>, AuditCheckpointAnchorError> {
    let amz_date = timestamp.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = timestamp.format("%Y%m%d").to_string();

    let mut canonical_map: BTreeMap<String, String> = BTreeMap::new();
    canonical_map.insert("host".to_owned(), normalize_header_value(host_header));
    canonical_map.insert(
        "x-amz-content-sha256".to_owned(),
        payload_sha256_hex.to_owned(),
    );
    canonical_map.insert("x-amz-date".to_owned(), amz_date.clone());

    for (name, value) in extra_headers {
        canonical_map.insert(
            name.as_str().to_ascii_lowercase(),
            normalize_header_value(value),
        );
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(canonical_map.len());
    for (name, value) in &canonical_map {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value);
        canonical_headers.push('\n');
        signed_header_names.push(name.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}",
        method.as_str()
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let credential_scope = format!("{date_stamp}/{region}/{SIGV4_SERVICE}/{SIGV4_TERMINATOR}");
    let string_to_sign =
        format!("{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let signing_key = derive_sigv4_signing_key(
        secret_access_key.expose_secret(),
        &date_stamp,
        region,
        SIGV4_SERVICE,
    );
    let signature =
        hex::encode(hmac_sha256(signing_key.as_slice(), string_to_sign.as_bytes()).as_slice());

    let authorization = Zeroizing::new(format!(
        "{SIGV4_ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        access_key_id.expose_secret()
    ));

    let mut out_headers: Vec<(HeaderName, HeaderValue)> =
        Vec::with_capacity(extra_headers.len() + 4);
    out_headers.push((HOST, to_header_value(host_header, "host")?));
    out_headers.push((
        HeaderName::from_static("x-amz-content-sha256"),
        to_header_value(payload_sha256_hex, "x-amz-content-sha256")?,
    ));
    out_headers.push((
        HeaderName::from_static("x-amz-date"),
        to_header_value(&amz_date, "x-amz-date")?,
    ));
    for (name, value) in extra_headers {
        out_headers.push((name.clone(), to_header_value(value, name.as_str())?));
    }
    let mut auth_val = to_header_value(&authorization, "authorization")?;
    auth_val.set_sensitive(true);
    out_headers.push((AUTHORIZATION, auth_val));

    Ok(out_headers)
}

fn to_header_value(value: &str, name: &str) -> Result<HeaderValue, AuditCheckpointAnchorError> {
    HeaderValue::from_str(value).map_err(|err| {
        AuditCheckpointAnchorError::Serialization(format!("invalid S3 HTTP header `{name}`: {err}"))
    })
}

fn normalize_header_value(value: &str) -> String {
    let trimmed = value.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn derive_sigv4_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(k_date.as_slice(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_slice(), service.as_bytes());
    hmac_sha256(k_service.as_slice(), SIGV4_TERMINATOR.as_bytes())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&hmac_key, data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(tag.as_ref());
    out
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = core::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn sigv4_uri_encode_bytes(input: &[u8], encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(input.len());
    for &byte in input {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || byte == b'-'
            || byte == b'_'
            || byte == b'.'
            || byte == b'~'
            || (!encode_slash && byte == b'/');
        if is_unreserved {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

fn sigv4_uri_encode(input: &str, encode_slash: bool) -> String {
    sigv4_uri_encode_bytes(input.as_bytes(), encode_slash)
}

fn extract_bounded_etag(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(MAX_ETAG_LEN).collect())
}

fn is_transient_s3_get_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

enum BoundedReadError {
    TooLarge(String),
    Transport(String),
}

impl BoundedReadError {
    fn into_message(self) -> String {
        match self {
            Self::TooLarge(msg) | Self::Transport(msg) => msg,
        }
    }
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).is_ok_and(|n| n > max_bytes)
    {
        return Err(BoundedReadError::TooLarge(format!(
            "response Content-Length {len} exceeds maximum allowed {max_bytes} bytes"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        let safe_err = err.without_url();
        BoundedReadError::Transport(format!("failed reading response body: {safe_err}"))
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BoundedReadError::TooLarge(format!(
                "response body exceeded maximum allowed {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use reqwest::header::RANGE;

    use super::*;

    #[test]
    fn sigv4_matches_official_aws_s3_get_object_test_vector() {
        // Official AWS S3 SigV4 GET /test.txt test vector.
        let timestamp = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).single().unwrap();
        let access_key = SecretString::new("AKIAIOSFODNN7EXAMPLE".to_owned());
        let secret_key = SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned());

        let headers = sign_sigv4_request(
            &Method::GET,
            "/test.txt",
            "",
            "examplebucket.s3.amazonaws.com",
            EMPTY_SHA256_HEX,
            &[(RANGE, "bytes=0-9".to_owned())],
            &access_key,
            &secret_key,
            "us-east-1",
            timestamp,
        )
        .unwrap();

        let auth_val = headers
            .iter()
            .find(|(name, _)| *name == AUTHORIZATION)
            .map(|(_, v)| v)
            .unwrap();
        assert!(auth_val.is_sensitive());
        assert_eq!(
            auth_val.to_str().unwrap(),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn checkpoints_equal_ct_checks_all_fields_including_pq_signature() {
        let sk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let base = sign_audit_checkpoint(
            UnsignedAuditCheckpoint {
                checkpoint_id: 2,
                head_seq: 42,
                head_entry_hash: [0x11; 32],
                prev_checkpoint_hash: [0x22; 32],
                captured_at_micros: 1_770_000_000_123_456,
                signer_key_id: "ckpt-key-1".to_owned(),
            },
            &sk,
        )
        .unwrap();

        assert!(checkpoints_equal_ct(&base, &base));

        let mut diff_ver = base.clone();
        diff_ver.format_version = 2;
        assert!(!checkpoints_equal_ct(&base, &diff_ver));

        let mut diff_alg = base.clone();
        diff_alg.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
        assert!(!checkpoints_equal_ct(&base, &diff_alg));

        let mut diff_prev = base.clone();
        diff_prev.prev_checkpoint_hash[0] ^= 0x01;
        assert!(!checkpoints_equal_ct(&base, &diff_prev));

        let mut diff_kid = base.clone();
        diff_kid.signer_key_id = "ckpt-key-other".to_owned();
        assert!(!checkpoints_equal_ct(&base, &diff_kid));

        let mut with_pq_a = base.clone();
        with_pq_a.pq_signature = Some(vec![0xAA, 0xBB, 0xCC]);
        assert!(!checkpoints_equal_ct(&base, &with_pq_a));
        assert!(!checkpoints_equal_ct(&with_pq_a, &base));
        assert!(checkpoints_equal_ct(&with_pq_a, &with_pq_a));

        let mut with_pq_b = with_pq_a.clone();
        with_pq_b.pq_signature = Some(vec![0xAA, 0xBB, 0xCD]);
        assert!(!checkpoints_equal_ct(&with_pq_a, &with_pq_b));

        let mut with_pq_short = with_pq_a.clone();
        with_pq_short.pq_signature = Some(vec![0xAA, 0xBB]);
        assert!(!checkpoints_equal_ct(&with_pq_a, &with_pq_short));
    }

    #[test]
    fn resolve_s3_force_path_style_defaults_and_overrides() {
        let aws_url = reqwest::Url::parse("https://s3.us-east-1.amazonaws.com").unwrap();
        let minio_url = reqwest::Url::parse("http://127.0.0.1:9000").unwrap();
        assert!(!resolve_s3_force_path_style(&aws_url, None));
        assert!(resolve_s3_force_path_style(&aws_url, Some(true)));
        assert!(resolve_s3_force_path_style(&minio_url, None));
        assert!(!resolve_s3_force_path_style(&minio_url, Some(false)));
    }
}
