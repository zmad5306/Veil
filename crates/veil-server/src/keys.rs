//! Client public-key registry and wrapped-only key envelope vault models.
//!
//! # Zero-Knowledge Invariant (HLR §3; Issue #21)
//! The server stores strictly:
//! - Validated 32-byte X25519 client device public keys (never private keys).
//! - Opaque resource indexes (`workspace_id`, `resource_id`, `current_blob_id`,
//!   `current_key_version`, opaque classification tags — zero filenames or content).
//! - Per-recipient wrapped key envelopes with algorithm/version metadata,
//!   ephemeral X25519 public key, nonce, wrapped DEK ciphertext, AEAD integrity
//!   tag, and AAD context bytes (never raw symmetric document keys).

use core::fmt;
use core::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use veil_core::crypto::{CipherSuite, KeyWrapAlgorithm};
use veil_core::storage::BlobId;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret};

use crate::error::ServerError;

/// Required byte length for an X25519 public key.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;

/// Required byte length for a 96-bit AEAD key-wrap nonce.
pub const WRAP_NONCE_LEN: usize = 12;

/// Required byte length for a 128-bit AEAD authentication tag.
pub const WRAP_TAG_LEN: usize = 16;

/// Minimum byte length of a wrapped 256-bit document key ciphertext.
pub const MIN_WRAPPED_KEY_CIPHERTEXT_LEN: usize = 32;

/// Maximum allowed length for an optional user-supplied device label.
pub const MAX_DEVICE_LABEL_LEN: usize = 64;

/// Maximum allowed length for an opaque resource classification tag.
pub const MAX_CLASSIFICATION_TAG_LEN: usize = 64;

/// Maximum number of opaque classification tags attached to a single resource.
pub const MAX_CLASSIFICATION_TAGS: usize = 32;

/// Known canonical Curve25519 low-order u-coordinates (RFC 7748 / `SafeCurves`).
const CURVE25519_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    // 0 (order 4 / identity)
    [0u8; 32],
    // 1 (order 4)
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p (non-canonical 0)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 (non-canonical 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Trust status of a registered client device public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKeyStatus {
    /// Device key is active and eligible to receive wrapped key envelopes.
    Active,
    /// Device key has been revoked and must be excluded from future key distribution.
    Revoked,
}

impl DeviceKeyStatus {
    /// Serializes the status to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    /// Parses a database status string into [`DeviceKeyStatus`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            other => Err(ServerError::Internal(format!(
                "unknown device key status in database: `{other}`"
            ))),
        }
    }
}

/// Device trust posture evaluated by ABAC policies.
///
/// Ordered from lowest trust (`Untrusted`) to highest trust (`Managed`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTrustPosture {
    /// Unverified or unmanaged endpoint posture.
    Untrusted,
    /// User-enrolled device with verified key registration.
    #[default]
    Trusted,
    /// Organization-managed / MDM-attested compliant device.
    Managed,
}

impl DeviceTrustPosture {
    /// Serializes the posture to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Trusted => "trusted",
            Self::Managed => "managed",
        }
    }

    /// Parses a database posture string into [`DeviceTrustPosture`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "untrusted" => Ok(Self::Untrusted),
            "trusted" => Ok(Self::Trusted),
            "managed" => Ok(Self::Managed),
            other => Err(ServerError::Internal(format!(
                "unknown device trust posture in database: `{other}`"
            ))),
        }
    }
}

/// Hardware / kernel isolation posture evaluated by ABAC policies
/// (Phase 3 Story #50; shared by #54 Windows VBS and #57 Apple Secure Enclave).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareIsolationPosture {
    /// Baseline software-only key handling (default for self-enrolled devices).
    #[default]
    SoftwareOnly,
    /// Windows Virtualization-Based Security (VBS) enclave-backed key isolation.
    WindowsVbsEnclave,
    /// Apple Secure Enclave non-exportable hardware key binding.
    AppleSecureEnclave,
    /// Linux kernel-hardened isolation (namespaces, cgroups v2, seccomp-bpf, MAC).
    LinuxKernelHardened,
}

impl HardwareIsolationPosture {
    /// Returns the canonical wire / database `snake_case` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoftwareOnly => "software_only",
            Self::WindowsVbsEnclave => "windows_vbs_enclave",
            Self::AppleSecureEnclave => "apple_secure_enclave",
            Self::LinuxKernelHardened => "linux_kernel_hardened",
        }
    }

    /// Serializes the posture to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        self.as_str()
    }

    /// Parses a database posture string into [`HardwareIsolationPosture`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "software_only" => Ok(Self::SoftwareOnly),
            "windows_vbs_enclave" => Ok(Self::WindowsVbsEnclave),
            "apple_secure_enclave" => Ok(Self::AppleSecureEnclave),
            "linux_kernel_hardened" => Ok(Self::LinuxKernelHardened),
            other => Err(ServerError::Internal(format!(
                "unknown device hardware isolation posture in database: `{other}`"
            ))),
        }
    }
}

impl fmt::Display for HardwareIsolationPosture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HardwareIsolationPosture {
    type Err = ServerError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "software_only" => Ok(Self::SoftwareOnly),
            "windows_vbs_enclave" => Ok(Self::WindowsVbsEnclave),
            "apple_secure_enclave" => Ok(Self::AppleSecureEnclave),
            "linux_kernel_hardened" => Ok(Self::LinuxKernelHardened),
            other => Err(ServerError::BadRequest {
                code: "INVALID_HARDWARE_POSTURE",
                message: format!("unknown hardware isolation posture: `{other}`"),
            }),
        }
    }
}

/// Asymmetric public-key algorithm supported for device key registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePublicKeyAlgorithm {
    /// Curve25519 / X25519 Diffie-Hellman key agreement public key.
    #[default]
    X25519,
}

impl DevicePublicKeyAlgorithm {
    /// Serializes the algorithm to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
        }
    }

    /// Parses a database algorithm string into [`DevicePublicKeyAlgorithm`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "x25519" => Ok(Self::X25519),
            other => Err(ServerError::Internal(format!(
                "unknown device key algorithm in database: `{other}`"
            ))),
        }
    }
}

/// Lifecycle status of a persisted wrapped key envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrappedEnvelopeStatus {
    /// Envelope is active and eligible for policy-authorized retrieval.
    Active,
    /// Envelope has been revoked (device revocation, role revocation, account revocation, or rotation).
    Revoked,
}

impl WrappedEnvelopeStatus {
    /// Serializes the envelope status to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    /// Parses a database envelope status string into [`WrappedEnvelopeStatus`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            other => Err(ServerError::Internal(format!(
                "unknown wrapped envelope status in database: `{other}`"
            ))),
        }
    }
}

/// Summary record for a registered client device public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredDeviceKey {
    /// Opaque device identifier.
    pub device_id: DeviceId,
    /// Current trust status of the device key.
    pub status: DeviceKeyStatus,
}

/// Full persisted record for a registered client X25519 device public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicKeyRecord {
    /// Opaque device identifier (primary key).
    pub device_id: DeviceId,
    /// Owning user identifier.
    pub user_id: UserId,
    /// Validated 32-byte X25519 public key.
    pub public_key_x25519: [u8; X25519_PUBLIC_KEY_LEN],
    /// Asymmetric key algorithm (`x25519`).
    pub algorithm: DevicePublicKeyAlgorithm,
    /// Device trust posture used by ABAC policies.
    pub trust_posture: DeviceTrustPosture,
    /// Server-controlled hardware isolation posture used by ABAC policies.
    pub hardware_isolation_posture: HardwareIsolationPosture,
    /// Optional non-secret human label for the device (never document metadata).
    pub label: Option<String>,
    /// Current trust status (`active` or `revoked`).
    pub status: DeviceKeyStatus,
    /// Enrollment timestamp.
    pub enrolled_at: DateTime<Utc>,
    /// Revocation timestamp (`None` while active).
    pub revoked_at: Option<DateTime<Utc>>,
}

impl DevicePublicKeyRecord {
    /// Encodes the 32-byte X25519 public key as standard Base64.
    #[must_use]
    pub fn public_key_b64(&self) -> String {
        BASE64_STANDARD.encode(self.public_key_x25519)
    }

    /// Returns the SHA-256 hex fingerprint of the X25519 public key for audit logging.
    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        public_key_fingerprint_hex(&self.public_key_x25519)
    }

    /// Converts this full record into a compact [`RegisteredDeviceKey`] summary.
    #[must_use]
    pub fn summary(&self) -> RegisteredDeviceKey {
        RegisteredDeviceKey {
            device_id: self.device_id.clone(),
            status: self.status,
        }
    }
}

/// Opaque resource index persisted in `opaque_resources`.
///
/// Strictly contains opaque identifiers, monotonic key version, and opaque
/// classification tags — zero filenames, zero document content, zero keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueResourceRecord {
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Opaque resource identifier.
    pub resource_id: ResourceId,
    /// Current opaque encrypted blob identifier in blind storage.
    pub current_blob_id: BlobId,
    /// Monotonically increasing key version (`>= 1`) preventing rollback attacks.
    pub current_key_version: u32,
    /// Opaque classification tags evaluated by ABAC rules (e.g. `["tier:restricted"]`).
    pub classification_tags: Vec<String>,
    /// User who registered the opaque resource.
    pub created_by: UserId,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Per-recipient wrapped document key envelope stored in `wrapped_key_envelopes`.
///
/// Contains strictly wrapped ciphertext and integrity/version metadata — never
/// unwrapped symmetric document keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKeyEnvelopeRecord {
    /// Unique envelope identifier.
    pub envelope_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Opaque resource identifier.
    pub resource_id: ResourceId,
    /// Target recipient user identifier.
    pub recipient_user_id: UserId,
    /// Target recipient device identifier whose X25519 key wraps the DEK.
    pub recipient_device_id: DeviceId,
    /// Monotonic key version (`>= 1`) bound into AAD and unique per `(workspace, resource, device)`.
    pub key_version: u32,
    /// Asymmetric KEM + AEAD wrapping algorithm.
    pub wrap_algorithm: KeyWrapAlgorithm,
    /// Symmetric AEAD suite protecting the underlying opaque document blob.
    pub payload_cipher_suite: CipherSuite,
    /// 32-byte ephemeral X25519 public key generated by the wrapping client.
    pub ephemeral_public_key: [u8; X25519_PUBLIC_KEY_LEN],
    /// 96-bit AEAD nonce used when wrapping the document key.
    pub nonce: [u8; WRAP_NONCE_LEN],
    /// Ciphertext bytes of the wrapped symmetric document key (minimum 32 bytes).
    pub wrapped_key_ciphertext: Vec<u8>,
    /// 128-bit AEAD authentication tag verifying ciphertext + AAD integrity.
    pub integrity_tag: [u8; WRAP_TAG_LEN],
    /// Canonical Associated Authenticated Data bytes binding workspace/resource/device/version.
    pub aad_context: Vec<u8>,
    /// Envelope lifecycle status (`active` or `revoked`).
    pub status: WrappedEnvelopeStatus,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Revocation timestamp (`None` while active).
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Result of atomically revoking a registered device key and its target envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRevocationResult {
    /// Revoked device identifier.
    pub device_id: DeviceId,
    /// Owning user identifier.
    pub user_id: UserId,
    /// Timestamp when revocation took effect.
    pub revoked_at: DateTime<Utc>,
    /// Number of active wrapped key envelopes cascade-revoked for this device.
    pub revoked_envelopes: u64,
}

/// Result of cascade-revoking all active devices and envelopes for a revoked user account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserKeyRevocationResult {
    /// Number of active devices revoked.
    pub revoked_devices: u64,
    /// Number of active wrapped key envelopes revoked.
    pub revoked_envelopes: u64,
}

/// Result of atomically rotating a resource's key version and wrapped envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotationResult {
    /// Updated opaque resource record with advanced `current_key_version`.
    pub resource: OpaqueResourceRecord,
    /// Number of superseded active envelopes revoked.
    pub revoked_previous_envelopes: u64,
    /// Number of newly stored active envelopes for `new_key_version`.
    pub stored_new_envelopes: u64,
}

/// Validates a raw 32-byte X25519 public key, rejecting wrong lengths, the
/// all-zero point, known Curve25519 low-order points, and any non-contributory
/// point (on the curve or its quadratic twist).
pub fn validate_x25519_public_key(
    bytes: &[u8],
) -> Result<[u8; X25519_PUBLIC_KEY_LEN], ServerError> {
    let key: [u8; X25519_PUBLIC_KEY_LEN] =
        bytes.try_into().map_err(|_| ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: format!(
                "X25519 public key must be exactly {X25519_PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            ),
        })?;

    if key.iter().all(|&b| b == 0) {
        return Err(ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "X25519 public key must not be all-zero".to_owned(),
        });
    }

    // Mask the unused MSB (bit 255) per RFC 7748 before checking canonical low-order points.
    let mut masked = key;
    masked[31] &= 0x7f;
    if CURVE25519_LOW_ORDER_POINTS
        .iter()
        .any(|low| *low == key || *low == masked)
    {
        return Err(ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "X25519 public key is a low-order Curve25519 point".to_owned(),
        });
    }

    // Perform a contributory Diffie-Hellman check with a fixed non-zero clamped scalar.
    // Because every clamped X25519 scalar is a multiple of 8 (curve cofactor = 8, twist cofactor = 4),
    // any low-order point on Curve25519 or its quadratic twist produces the all-zero shared secret
    // and fails `was_contributory()`.
    let probe_secret = StaticSecret::from([0x42; 32]);
    let candidate = DalekPublicKey::from(key);
    let shared = probe_secret.diffie_hellman(&candidate);
    if !shared.was_contributory() {
        return Err(ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "X25519 public key failed contributory Curve25519 validation".to_owned(),
        });
    }

    Ok(key)
}

/// Decodes a Base64-encoded X25519 public key and validates it with
/// [`validate_x25519_public_key`].
pub fn decode_and_validate_x25519_b64(
    encoded: &str,
) -> Result<[u8; X25519_PUBLIC_KEY_LEN], ServerError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "public_key_b64 must not be empty".to_owned(),
        });
    }
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|_| ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "public_key_b64 is not valid standard Base64".to_owned(),
        })?;
    validate_x25519_public_key(&decoded)
}

/// Validates an optional human-readable device label.
pub fn validate_device_label(label: Option<String>) -> Result<Option<String>, ServerError> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_DEVICE_LABEL_LEN || trimmed.chars().any(char::is_control) {
        return Err(ServerError::BadRequest {
            code: "INVALID_DEVICE_LABEL",
            message: format!(
                "device label must be at most {MAX_DEVICE_LABEL_LEN} printable characters"
            ),
        });
    }
    Ok(Some(trimmed))
}

/// Validates a list of opaque resource classification tags.
pub fn validate_classification_tags(tags: &[String]) -> Result<(), ServerError> {
    if tags.len() > MAX_CLASSIFICATION_TAGS {
        return Err(ServerError::BadRequest {
            code: "INVALID_CLASSIFICATION_TAGS",
            message: format!("at most {MAX_CLASSIFICATION_TAGS} classification tags are allowed"),
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_CLASSIFICATION_TAG_LEN
            || !tag.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':' || b == b'.'
            })
        {
            return Err(ServerError::BadRequest {
                code: "INVALID_CLASSIFICATION_TAGS",
                message: format!(
                    "classification tag `{tag}` must be 1..={MAX_CLASSIFICATION_TAG_LEN} ASCII alphanumeric/[-_: .] characters"
                ),
            });
        }
    }
    Ok(())
}

/// Validates structural and lifecycle invariants of a [`DevicePublicKeyRecord`]
/// before persistence (matching the PostgreSQL `CHECK` constraints).
pub fn validate_device_record(record: &DevicePublicKeyRecord) -> Result<(), ServerError> {
    validate_x25519_public_key(&record.public_key_x25519)?;
    match (record.status, record.revoked_at) {
        (DeviceKeyStatus::Active, None) | (DeviceKeyStatus::Revoked, Some(_)) => Ok(()),
        (DeviceKeyStatus::Active, Some(_)) => Err(ServerError::BadRequest {
            code: "INVALID_DEVICE_RECORD",
            message: "active device key record must not have revoked_at set".to_owned(),
        }),
        (DeviceKeyStatus::Revoked, None) => Err(ServerError::BadRequest {
            code: "INVALID_DEVICE_RECORD",
            message: "revoked device key record must have revoked_at set".to_owned(),
        }),
    }
}

/// Validates cryptographic structural and lifecycle invariants of a
/// [`WrappedKeyEnvelopeRecord`] before persistence (matching the PostgreSQL
/// `CHECK` constraints).
pub fn validate_wrapped_envelope(envelope: &WrappedKeyEnvelopeRecord) -> Result<(), ServerError> {
    if envelope.key_version == 0 {
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_VERSION",
            message: "envelope key_version must be >= 1".to_owned(),
        });
    }
    validate_x25519_public_key(&envelope.ephemeral_public_key)?;
    if envelope.wrapped_key_ciphertext.len() < MIN_WRAPPED_KEY_CIPHERTEXT_LEN {
        return Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: format!(
                "wrapped_key_ciphertext must be at least {MIN_WRAPPED_KEY_CIPHERTEXT_LEN} bytes"
            ),
        });
    }
    if envelope.aad_context.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: "aad_context must not be empty".to_owned(),
        });
    }
    match (envelope.status, envelope.revoked_at) {
        (WrappedEnvelopeStatus::Active, None) | (WrappedEnvelopeStatus::Revoked, Some(_)) => Ok(()),
        (WrappedEnvelopeStatus::Active, Some(_)) => Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: "active wrapped key envelope must not have revoked_at set".to_owned(),
        }),
        (WrappedEnvelopeStatus::Revoked, None) => Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: "revoked wrapped key envelope must have revoked_at set".to_owned(),
        }),
    }
}

/// Parses a database [`KeyWrapAlgorithm`] string.
pub fn parse_wrap_algorithm(raw: &str) -> Result<KeyWrapAlgorithm, ServerError> {
    match raw {
        "x25519-hkdf-sha256-aes-256-gcm" => Ok(KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm),
        "x25519-hkdf-sha256-chacha20-poly1305" => {
            Ok(KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305)
        }
        other => Err(ServerError::Internal(format!(
            "unknown wrap_algorithm in database: `{other}`"
        ))),
    }
}

/// Parses a client-supplied [`KeyWrapAlgorithm`] identifier string.
pub fn parse_wrap_algorithm_input(raw: &str) -> Result<KeyWrapAlgorithm, ServerError> {
    match raw.trim() {
        "x25519-hkdf-sha256-aes-256-gcm" => Ok(KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm),
        "x25519-hkdf-sha256-chacha20-poly1305" => {
            Ok(KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305)
        }
        other => Err(ServerError::BadRequest {
            code: "INVALID_WRAP_ALGORITHM",
            message: format!(
                "unsupported wrap_algorithm `{other}`; expected `x25519-hkdf-sha256-aes-256-gcm` or `x25519-hkdf-sha256-chacha20-poly1305`"
            ),
        }),
    }
}

/// Parses a database [`CipherSuite`] string.
pub fn parse_cipher_suite(raw: &str) -> Result<CipherSuite, ServerError> {
    match raw {
        "aes-256-gcm" => Ok(CipherSuite::Aes256Gcm),
        "chacha20-poly1305" => Ok(CipherSuite::ChaCha20Poly1305),
        other => Err(ServerError::Internal(format!(
            "unknown payload_cipher_suite in database: `{other}`"
        ))),
    }
}

/// Parses a client-supplied [`CipherSuite`] identifier string.
pub fn parse_cipher_suite_input(raw: &str) -> Result<CipherSuite, ServerError> {
    match raw.trim() {
        "aes-256-gcm" => Ok(CipherSuite::Aes256Gcm),
        "chacha20-poly1305" => Ok(CipherSuite::ChaCha20Poly1305),
        other => Err(ServerError::BadRequest {
            code: "INVALID_CIPHER_SUITE",
            message: format!(
                "unsupported payload_cipher_suite `{other}`; expected `aes-256-gcm` or `chacha20-poly1305`"
            ),
        }),
    }
}

/// Returns the SHA-256 hex fingerprint of a 32-byte X25519 public key.
#[must_use]
pub fn public_key_fingerprint_hex(key: &[u8; X25519_PUBLIC_KEY_LEN]) -> String {
    let digest = Sha256::digest(key);
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_generated_x25519_public_keys() {
        let secret = StaticSecret::from([0x19; 32]);
        let public = DalekPublicKey::from(&secret);
        let validated = validate_x25519_public_key(public.as_bytes()).unwrap();
        assert_eq!(validated, *public.as_bytes());

        let b64 = BASE64_STANDARD.encode(validated);
        assert_eq!(decode_and_validate_x25519_b64(&b64).unwrap(), validated);
    }

    #[test]
    fn rejects_invalid_lengths_bad_base64_and_all_zero_key() {
        assert!(validate_x25519_public_key(&[1u8; 31]).is_err());
        assert!(validate_x25519_public_key(&[1u8; 33]).is_err());
        assert!(validate_x25519_public_key(&[0u8; 32]).is_err());
        assert!(decode_and_validate_x25519_b64("not!!valid!!b64").is_err());
        assert!(decode_and_validate_x25519_b64("AAAA").is_err());
    }

    #[test]
    fn rejects_all_curve25519_low_order_points_and_high_bit_variants() {
        for point in CURVE25519_LOW_ORDER_POINTS {
            assert!(
                validate_x25519_public_key(&point).is_err(),
                "low-order point must be rejected: {point:?}"
            );
            let mut with_high_bit = point;
            with_high_bit[31] |= 0x80;
            assert!(
                validate_x25519_public_key(&with_high_bit).is_err(),
                "high-bit low-order point variant must be rejected: {with_high_bit:?}"
            );
        }
    }

    #[test]
    fn validates_classification_tags_and_rejects_unsafe_values() {
        assert!(
            validate_classification_tags(&[
                "tier:restricted".to_owned(),
                "dept_board-2026".to_owned()
            ])
            .is_ok()
        );
        assert!(validate_classification_tags(&[String::new()]).is_err());
        assert!(validate_classification_tags(&["bad tag with spaces".to_owned()]).is_err());
        assert!(validate_classification_tags(&["../traversal".to_owned()]).is_err());
    }
}
