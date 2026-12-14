//! Client public-key registry and wrapped-only key envelope vault models.
//!
//! # Zero-Knowledge Invariant (HLR §3; Issues #21 & #114)
//! The server stores strictly:
//! - Validated 32-byte X25519 and optional 1,184-byte FIPS 203 ML-KEM-768 client
//!   device public keys (never private scalars or seeds).
//! - Opaque resource indexes (`workspace_id`, `resource_id`, `current_blob_id`,
//!   `current_key_version`, opaque classification tags — zero filenames or content).
//! - Per-recipient wrapped key envelopes with algorithm/version metadata,
//!   ephemeral X25519 public key, optional 1,088-byte ML-KEM-768 KEM ciphertext,
//!   nonce, wrapped DEK/WKEK ciphertext, AEAD integrity tag, and AAD context bytes
//!   (never raw symmetric document keys).

use core::fmt;
use core::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use veil_core::crypto::{
    CipherSuite, ED25519_PUBLIC_KEY_LEN as CORE_ED25519_PUBLIC_KEY_LEN, Ed25519VerifyingKey,
    KeyWrapAlgorithm, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PUBLIC_KEY_LEN, MlKem768PublicKey,
};
use veil_core::storage::BlobId;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId, is_workspace_manifest_resource_id};
use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret};

use crate::error::ServerError;

/// Required byte length for an X25519 public key.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;

/// Required byte length for an Ed25519 device `DPoP` verifying key (ADR-005 §2.2).
pub const ED25519_PUBLIC_KEY_LEN: usize = CORE_ED25519_PUBLIC_KEY_LEN;

/// Required byte length for an ML-KEM-768 public encapsulation key (NIST FIPS 203).
pub const MLKEM768_PUBLIC_KEY_LEN: usize = ML_KEM_768_PUBLIC_KEY_LEN;

/// Required byte length for an ML-KEM-768 ciphertext (NIST FIPS 203).
pub const MLKEM768_CIPHERTEXT_LEN: usize = ML_KEM_768_CIPHERTEXT_LEN;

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

/// Canonical `wkek_stale_reason` recorded when a device key is revoked.
pub const WKEK_STALE_REASON_DEVICE_REVOKED: &str = "DEVICE_REVOKED";

/// Canonical `wkek_stale_reason` recorded when a user account and all its keys are revoked.
pub const WKEK_STALE_REASON_ACCOUNT_REVOKED: &str = "ACCOUNT_REVOKED";

/// Canonical `wkek_stale_reason` recorded when a workspace-level member role (`resource_id = ''`) is revoked.
pub const WKEK_STALE_REASON_MEMBER_ROLE_REVOKED: &str = "MEMBER_ROLE_REVOKED";

/// Canonical `wkek_stale_reason` recorded when active workspace manifest envelopes are directly revoked.
pub const WKEK_STALE_REASON_ENVELOPE_REVOKED: &str = "ENVELOPE_REVOKED";

/// Workspace key (`WKEK`) epoch lifecycle state persisted on `opaque_resources` (ADR-005 §3.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WkekEpochStatus {
    /// Workspace key epoch is active and eligible for team-pool writes and manifest sharing.
    #[default]
    Active,
    /// Workspace key epoch is stale after a device, account, member-role, or manifest-envelope
    /// revocation; team-pool writes and manifest sharing fail closed until `rotate-wkek` succeeds.
    Stale,
}

impl WkekEpochStatus {
    /// Returns the canonical wire / database `snake_case` string (`"active"` or `"stale"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Stale => "stale",
        }
    }

    /// Serializes the status to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        self.as_str()
    }

    /// Parses a database status string into [`WkekEpochStatus`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "active" => Ok(Self::Active),
            "stale" => Ok(Self::Stale),
            other => Err(ServerError::Internal(format!(
                "unknown wkek_epoch_status in database: `{other}`"
            ))),
        }
    }

    /// Returns `true` iff this epoch is stale.
    #[must_use]
    pub const fn is_stale(self) -> bool {
        matches!(self, Self::Stale)
    }
}

impl fmt::Display for WkekEpochStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Atomic snapshot of a workspace manifest's WKEK version and stale-epoch posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceWkekEpochState {
    /// Current workspace manifest key version (`wk_version >= 1`).
    pub wk_version: u32,
    /// Current WKEK epoch status (`active` or `stale`).
    pub status: WkekEpochStatus,
    /// Earliest revocation reason that marked this epoch stale (`None` when `Active`).
    pub stale_reason: Option<String>,
    /// Earliest timestamp when this epoch transitioned to `Stale` (`None` when `Active`).
    pub stale_since: Option<DateTime<Utc>>,
}

impl WorkspaceWkekEpochState {
    /// Returns `true` iff the workspace WKEK epoch is currently `Stale`.
    #[must_use]
    pub const fn is_stale(&self) -> bool {
        self.status.is_stale()
    }
}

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
    /// Device key has been enrolled on a rooted account and awaits `RSK_u`-signed
    /// roster approval (`#124` pairing) before participating in key distribution or `DPoP`.
    PendingApproval,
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
            Self::PendingApproval => "pending_approval",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    /// Parses a database status string into [`DeviceKeyStatus`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "pending_approval" => Ok(Self::PendingApproval),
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
pub enum DevicePublicKeyAlgorithm {
    /// Curve25519 / X25519 Diffie-Hellman key agreement public key.
    #[default]
    #[serde(rename = "x25519")]
    X25519,
    /// Post-Quantum Hybrid X25519 + ML-KEM-768 (NIST FIPS 203) device keypair.
    #[serde(rename = "x25519-mlkem768")]
    X25519MlKem768,
}

impl DevicePublicKeyAlgorithm {
    /// Serializes the algorithm to its canonical database text value.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
            Self::X25519MlKem768 => "x25519-mlkem768",
        }
    }

    /// Parses a database algorithm string into [`DevicePublicKeyAlgorithm`].
    pub fn from_db_str(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "x25519" => Ok(Self::X25519),
            "x25519-mlkem768" => Ok(Self::X25519MlKem768),
            other => Err(ServerError::Internal(format!(
                "unknown device key algorithm in database: `{other}`"
            ))),
        }
    }

    /// Returns `true` if this device key algorithm provides Post-Quantum Hybrid protection.
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }

    /// Converts this device algorithm into the canonical ADR-005 [`veil_core::crypto::RosterKemAlgorithm`].
    #[must_use]
    pub const fn to_roster_kem_algorithm(self) -> veil_core::crypto::RosterKemAlgorithm {
        match self {
            Self::X25519 => veil_core::crypto::RosterKemAlgorithm::X25519,
            Self::X25519MlKem768 => veil_core::crypto::RosterKemAlgorithm::X25519MlKem768,
        }
    }
}

/// Parses a client-supplied device public-key algorithm identifier string.
pub fn parse_device_algorithm_input(raw: &str) -> Result<DevicePublicKeyAlgorithm, ServerError> {
    match raw.trim() {
        "x25519" => Ok(DevicePublicKeyAlgorithm::X25519),
        "x25519-mlkem768" => Ok(DevicePublicKeyAlgorithm::X25519MlKem768),
        other => Err(ServerError::BadRequest {
            code: "INVALID_DEVICE_ALGORITHM",
            message: format!(
                "unsupported device key algorithm `{other}`; expected `x25519` or `x25519-mlkem768`"
            ),
        }),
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

/// Full persisted record for a registered client device public key (`x25519` or `x25519-mlkem768`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicKeyRecord {
    /// Opaque device identifier (primary key).
    pub device_id: DeviceId,
    /// Owning user identifier.
    pub user_id: UserId,
    /// Validated 32-byte X25519 public key.
    pub public_key_x25519: [u8; X25519_PUBLIC_KEY_LEN],
    /// Optional validated 1,184-byte ML-KEM-768 encapsulation key (present iff `x25519-mlkem768`).
    /// Heap-allocated (`Vec<u8>`) to keep async store futures compact.
    pub public_key_mlkem768: Option<Vec<u8>>,
    /// Optional validated 32-byte Ed25519 device `DPoP` verifying key (ADR-005 §4.1).
    pub public_key_ed25519: Option<[u8; ED25519_PUBLIC_KEY_LEN]>,
    /// Asymmetric key algorithm (`x25519` or `x25519-mlkem768`).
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

    /// Encodes the optional 1,184-byte ML-KEM-768 public key as standard Base64.
    #[must_use]
    pub fn public_key_mlkem768_b64(&self) -> Option<String> {
        self.public_key_mlkem768
            .as_ref()
            .map(|bytes| BASE64_STANDARD.encode(bytes))
    }

    /// Encodes the optional 32-byte Ed25519 `DPoP` public key as standard Base64.
    #[must_use]
    pub fn public_key_ed25519_b64(&self) -> Option<String> {
        self.public_key_ed25519
            .as_ref()
            .map(|bytes| BASE64_STANDARD.encode(bytes))
    }

    /// Returns the SHA-256 hex fingerprint of the X25519 public key for audit logging.
    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        public_key_fingerprint_hex(&self.public_key_x25519)
    }

    /// Returns the SHA-256 hex fingerprint of the optional ML-KEM-768 public key for audit logging.
    #[must_use]
    pub fn public_key_mlkem768_fingerprint_hex(&self) -> Option<String> {
        self.public_key_mlkem768
            .as_ref()
            .map(|bytes| hex::encode(Sha256::digest(bytes)))
    }

    /// Returns the SHA-256 hex fingerprint of the optional Ed25519 `DPoP` public key for audit logging.
    #[must_use]
    pub fn public_key_ed25519_fingerprint_hex(&self) -> Option<String> {
        self.public_key_ed25519
            .as_ref()
            .map(public_key_fingerprint_hex)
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
    /// WKEK epoch status (`Active` for newly created resources and non-manifest docs;
    /// transitions `Active -> Stale` on revocations and `Stale -> Active` on manifest rotation).
    pub wkek_epoch_status: WkekEpochStatus,
    /// Earliest stale reason (present iff `wkek_epoch_status == WkekEpochStatus::Stale`).
    pub wkek_stale_reason: Option<String>,
    /// Earliest stale transition timestamp (present iff `wkek_epoch_status == WkekEpochStatus::Stale`).
    pub wkek_stale_since: Option<DateTime<Utc>>,
}

impl OpaqueResourceRecord {
    /// Projects this resource record's current WKEK version and stale-epoch posture.
    #[must_use]
    pub fn wkek_epoch_state(&self) -> WorkspaceWkekEpochState {
        WorkspaceWkekEpochState {
            wk_version: self.current_key_version,
            status: self.wkek_epoch_status,
            stale_reason: self.wkek_stale_reason.clone(),
            stale_since: self.wkek_stale_since,
        }
    }
}

/// Returns `true` if `reason` is one of the four canonical ADR-005 `wkek_stale_reason` constants.
#[must_use]
pub fn is_canonical_wkek_stale_reason(reason: &str) -> bool {
    matches!(
        reason,
        WKEK_STALE_REASON_DEVICE_REVOKED
            | WKEK_STALE_REASON_ACCOUNT_REVOKED
            | WKEK_STALE_REASON_MEMBER_ROLE_REVOKED
            | WKEK_STALE_REASON_ENVELOPE_REVOKED
    )
}

/// Validates that an [`OpaqueResourceRecord`]'s `wkek_epoch_status`, `wkek_stale_reason`, and
/// `wkek_stale_since` satisfy `chk_opaque_resources_wkek_stale_consistency` (Migration `0011`),
/// use a canonical ADR-005 reason constant, and never mark non-manifest resources as `stale`.
pub fn validate_opaque_resource_wkek_state(
    resource: &OpaqueResourceRecord,
) -> Result<(), ServerError> {
    match resource.wkek_epoch_status {
        WkekEpochStatus::Active => {
            if resource.wkek_stale_reason.is_some() || resource.wkek_stale_since.is_some() {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WKEK_EPOCH_STATE",
                    message: "active wkek_epoch_status must have null wkek_stale_reason and wkek_stale_since".to_owned(),
                });
            }
        }
        WkekEpochStatus::Stale => {
            if !is_workspace_manifest_resource_id(resource.resource_id.as_str()) {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WKEK_EPOCH_STATE",
                    message:
                        "stale wkek_epoch_status is only permitted on workspace manifest resources"
                            .to_owned(),
                });
            }
            let reason_valid = resource
                .wkek_stale_reason
                .as_deref()
                .is_some_and(is_canonical_wkek_stale_reason);
            if !reason_valid || resource.wkek_stale_since.is_none() {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WKEK_EPOCH_STATE",
                    message: "stale wkek_epoch_status requires a canonical wkek_stale_reason and wkek_stale_since".to_owned(),
                });
            }
        }
    }
    Ok(())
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
    /// Target recipient device identifier whose key wraps the DEK/WKEK.
    pub recipient_device_id: DeviceId,
    /// Monotonic key version (`>= 1`) bound into AAD and unique per `(workspace, resource, device)`.
    pub key_version: u32,
    /// Asymmetric KEM + AEAD wrapping algorithm.
    pub wrap_algorithm: KeyWrapAlgorithm,
    /// Symmetric AEAD suite protecting the underlying opaque document blob.
    pub payload_cipher_suite: CipherSuite,
    /// 32-byte ephemeral X25519 public key generated by the wrapping client.
    pub ephemeral_public_key: [u8; X25519_PUBLIC_KEY_LEN],
    /// Optional 1,088-byte FIPS 203 ML-KEM-768 ciphertext (present iff `wrap_algorithm.is_hybrid()`).
    /// Heap-allocated (`Vec<u8>`) to keep async store futures compact.
    pub kem_ciphertext: Option<Vec<u8>>,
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

/// Lightweight wrap-algorithm posture summary projected strictly for a single
/// `(workspace_id, resource_id, key_version)` epoch without loading historical
/// epochs, recipient identities, or key ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EpochWrapPosture {
    /// `true` iff at least one active, non-revoked PQ-hybrid envelope exists at `key_version`.
    pub has_active_pq_hybrid: bool,
    /// `true` iff ANY envelope (active OR revoked) at `key_version` used a classical wrap algorithm.
    pub has_any_classical: bool,
}

impl EpochWrapPosture {
    /// Returns `true` iff the queried key epoch has at least one active PQ-hybrid
    /// envelope and zero classical envelopes (active or revoked — preventing
    /// HNDL-tainted WKEKs from appearing PQ-clean).
    #[must_use]
    pub const fn all_active_envelopes_pq_hybrid(self) -> bool {
        self.has_active_pq_hybrid && !self.has_any_classical
    }
}

/// Single `O(1)` `WKEK -> DEK` wrapped file key record stored in `workspace_wrapped_deks`.
///
/// Contains strictly AEAD-wrapped ciphertext and integrity/version metadata — never
/// unwrapped workspace keys or unwrapped per-file document keys. Redacts cryptographic
/// bytes in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceWrappedDekRecord {
    /// Unique wrapped DEK identifier.
    pub wrapped_dek_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Opaque document/resource identifier (never the workspace manifest resource).
    pub resource_id: ResourceId,
    /// Monotonic per-document DEK version (`>= 1`).
    pub key_version: u32,
    /// Workspace key (`WKEK`) version (`>= 1`) under which this DEK was wrapped.
    pub wk_version: u32,
    /// Symmetric AEAD wrapping suite (`aes-256-gcm` or `chacha20-poly1305`).
    pub wrap_algorithm: CipherSuite,
    /// Symmetric AEAD suite protecting the underlying opaque document blob.
    pub payload_cipher_suite: CipherSuite,
    /// 96-bit AEAD nonce used when wrapping the document key.
    pub nonce: [u8; WRAP_NONCE_LEN],
    /// Ciphertext bytes of the wrapped 256-bit document key (minimum 32 bytes).
    pub wrapped_dek_ciphertext: Vec<u8>,
    /// 128-bit AEAD authentication tag verifying ciphertext + AAD integrity.
    pub integrity_tag: [u8; WRAP_TAG_LEN],
    /// Canonical Associated Authenticated Data bytes binding workspace/resource/versions/suites.
    pub aad_context: Vec<u8>,
    /// Lifecycle status (`active` or `revoked`).
    pub status: WrappedEnvelopeStatus,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Revocation timestamp (`None` while active).
    pub revoked_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for WorkspaceWrappedDekRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceWrappedDekRecord")
            .field("wrapped_dek_id", &self.wrapped_dek_id)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("key_version", &self.key_version)
            .field("wk_version", &self.wk_version)
            .field("wrap_algorithm", &self.wrap_algorithm)
            .field("payload_cipher_suite", &self.payload_cipher_suite)
            .field("nonce_len", &self.nonce.len())
            .field(
                "wrapped_dek_ciphertext_len",
                &self.wrapped_dek_ciphertext.len(),
            )
            .field("integrity_tag_len", &self.integrity_tag.len())
            .field("aad_context_len", &self.aad_context.len())
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("revoked_at", &self.revoked_at)
            .finish()
    }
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
    /// Sorted, deduplicated workspace IDs whose active manifest epoch was marked `stale`
    /// because this device held a manifest envelope at `current_key_version`.
    pub affected_stale_workspace_ids: Vec<WorkspaceId>,
}

/// Result of cascade-revoking all active devices and envelopes for a revoked user account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserKeyRevocationResult {
    /// Number of active devices revoked.
    pub revoked_devices: u64,
    /// Number of active wrapped key envelopes revoked.
    pub revoked_envelopes: u64,
    /// Sorted, deduplicated workspace IDs whose active manifest epoch was marked `stale`
    /// because this user held a manifest envelope at `current_key_version`.
    pub affected_stale_workspace_ids: Vec<WorkspaceId>,
}

/// Result of atomically revoking a user account (`accounts.status = 'revoked'`),
/// its active sessions and step-up assertions, all active devices and envelopes,
/// and transitioning affected workspace manifests to `stale` in a single transaction (M-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRevocationResult {
    /// Number of active sessions revoked.
    pub revoked_sessions: u64,
    /// Number of active devices revoked.
    pub revoked_devices: u64,
    /// Number of active wrapped key envelopes revoked.
    pub revoked_envelopes: u64,
    /// Sorted, deduplicated workspace IDs whose active manifest epoch was marked `stale`
    /// because this user held a manifest envelope at `current_key_version`.
    pub affected_stale_workspace_ids: Vec<WorkspaceId>,
}

/// Result of atomically rotating a resource's key version and wrapped envelopes / wrapped DEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotationResult {
    /// Updated opaque resource record with advanced `current_key_version`.
    pub resource: OpaqueResourceRecord,
    /// Number of superseded active per-device envelopes revoked.
    pub revoked_previous_envelopes: u64,
    /// Number of newly stored active per-device envelopes for `new_key_version`.
    pub stored_new_envelopes: u64,
    /// Number of superseded active `workspace_wrapped_deks` rows revoked.
    pub revoked_previous_workspace_wrapped_deks: u64,
    /// Newly persisted active `workspace_wrapped_dek` record if rotated into team-pool mode.
    pub workspace_wrapped_dek: Option<WorkspaceWrappedDekRecord>,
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

/// Validates an ML-KEM-768 encapsulation (public) key per NIST FIPS 203 §7.2
/// (exact 1,184 bytes and every 12-bit polynomial coefficient `< q = 3329`).
pub fn validate_mlkem768_public_key(raw: &[u8]) -> Result<Vec<u8>, ServerError> {
    let validated =
        MlKem768PublicKey::try_from_slice(raw).map_err(|err| ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: format!("invalid ML-KEM-768 public key: {err}"),
        })?;
    Ok(validated.as_bytes().to_vec())
}

/// Decodes a Base64-encoded ML-KEM-768 public key and validates it per FIPS 203 §7.2.
pub fn decode_and_validate_mlkem768_b64(encoded: &str) -> Result<Vec<u8>, ServerError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "public_key_mlkem768_b64 must not be empty".to_owned(),
        });
    }
    let bytes = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|_| ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "public_key_mlkem768_b64 is not valid standard Base64".to_owned(),
        })?;
    validate_mlkem768_public_key(&bytes)
}

/// Decodes a Base64-encoded ML-KEM-768 KEM ciphertext and validates its exact 1,088-byte length.
pub fn decode_and_validate_kem_ciphertext_b64(encoded: &str) -> Result<Vec<u8>, ServerError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: "kem_ciphertext_b64 must not be empty".to_owned(),
        });
    }
    let bytes = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|_| ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: "kem_ciphertext_b64 is not valid standard Base64".to_owned(),
        })?;
    if bytes.len() != MLKEM768_CIPHERTEXT_LEN {
        return Err(ServerError::BadRequest {
            code: "INVALID_WRAPPED_ENVELOPE",
            message: format!(
                "kem_ciphertext must be exactly {MLKEM768_CIPHERTEXT_LEN} bytes, got {}",
                bytes.len()
            ),
        });
    }
    Ok(bytes)
}

/// Enforces unconditional device-vs-envelope algorithm consistency (no silent downgrade and
/// no unsupported hybrid wrap targeting a classical-only device):
/// - Classical `x25519` devices ONLY accept classical `x25519-*` wrap algorithms.
/// - Hybrid `x25519-mlkem768` devices ONLY accept hybrid `x25519-mlkem768-*` wrap algorithms.
pub fn validate_envelope_device_algorithm_compatibility(
    device_algorithm: DevicePublicKeyAlgorithm,
    wrap_algorithm: KeyWrapAlgorithm,
) -> Result<(), ServerError> {
    match (device_algorithm, wrap_algorithm.is_hybrid()) {
        (DevicePublicKeyAlgorithm::X25519, false)
        | (DevicePublicKeyAlgorithm::X25519MlKem768, true) => Ok(()),
        (DevicePublicKeyAlgorithm::X25519, true) => Err(ServerError::BadRequest {
            code: "WRAP_ALGORITHM_DEVICE_MISMATCH",
            message: format!(
                "hybrid wrap_algorithm `{}` cannot target a classical `x25519` device lacking an ML-KEM-768 public key",
                wrap_algorithm.as_str()
            ),
        }),
        (DevicePublicKeyAlgorithm::X25519MlKem768, false) => Err(ServerError::BadRequest {
            code: "WRAP_ALGORITHM_DEVICE_MISMATCH",
            message: format!(
                "classical wrap_algorithm `{}` cannot downgrade a hybrid `x25519-mlkem768` device",
                wrap_algorithm.as_str()
            ),
        }),
    }
}

/// Validates a raw 32-byte Ed25519 device `DPoP` verifying key, rejecting wrong
/// lengths, invalid curve encodings, and small-order/weak torsion points.
pub fn validate_ed25519_public_key(
    bytes: &[u8],
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], ServerError> {
    let key =
        Ed25519VerifyingKey::try_from_slice(bytes).map_err(|err| ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: format!("invalid Ed25519 public key: {err}"),
        })?;
    Ok(*key.as_bytes())
}

/// Decodes a standard Base64-encoded Ed25519 public key and validates it with
/// [`validate_ed25519_public_key`].
pub fn decode_and_validate_ed25519_b64(
    encoded: &str,
) -> Result<[u8; ED25519_PUBLIC_KEY_LEN], ServerError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "public_key_ed25519_b64 must not be empty".to_owned(),
        });
    }
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|_| ServerError::BadRequest {
            code: "INVALID_PUBLIC_KEY",
            message: "public_key_ed25519_b64 is not valid standard Base64".to_owned(),
        })?;
    validate_ed25519_public_key(&decoded)
}

/// Validates structural and lifecycle invariants of a [`DevicePublicKeyRecord`]
/// before persistence (matching the PostgreSQL `CHECK` constraints).
pub fn validate_device_record(record: &DevicePublicKeyRecord) -> Result<(), ServerError> {
    validate_x25519_public_key(&record.public_key_x25519)?;
    if let Some(ed25519_bytes) = record.public_key_ed25519.as_ref() {
        let _ = validate_ed25519_public_key(ed25519_bytes)?;
    }
    match (record.algorithm, record.public_key_mlkem768.as_deref()) {
        (DevicePublicKeyAlgorithm::X25519, None) => {}
        (DevicePublicKeyAlgorithm::X25519, Some(_)) => {
            return Err(ServerError::BadRequest {
                code: "INVALID_DEVICE_RECORD",
                message: "classical `x25519` device record must not include public_key_mlkem768"
                    .to_owned(),
            });
        }
        (DevicePublicKeyAlgorithm::X25519MlKem768, Some(mlkem_bytes)) => {
            let _ = validate_mlkem768_public_key(mlkem_bytes)?;
        }
        (DevicePublicKeyAlgorithm::X25519MlKem768, None) => {
            return Err(ServerError::BadRequest {
                code: "INVALID_DEVICE_RECORD",
                message: "hybrid `x25519-mlkem768` device record requires a 1184-byte public_key_mlkem768"
                    .to_owned(),
            });
        }
    }
    match (record.status, record.revoked_at) {
        (DeviceKeyStatus::PendingApproval | DeviceKeyStatus::Active, None)
        | (DeviceKeyStatus::Revoked, Some(_)) => Ok(()),
        (DeviceKeyStatus::PendingApproval, Some(_)) => Err(ServerError::BadRequest {
            code: "INVALID_DEVICE_RECORD",
            message: "pending_approval device key record must not have revoked_at set".to_owned(),
        }),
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
    match (
        envelope.wrap_algorithm.is_hybrid(),
        envelope.kem_ciphertext.as_deref(),
    ) {
        (false, None) => {}
        (false, Some(_)) => {
            return Err(ServerError::BadRequest {
                code: "INVALID_WRAPPED_ENVELOPE",
                message: format!(
                    "classical wrap_algorithm `{}` must not include kem_ciphertext",
                    envelope.wrap_algorithm.as_str()
                ),
            });
        }
        (true, Some(ct)) => {
            if ct.len() != MLKEM768_CIPHERTEXT_LEN {
                return Err(ServerError::BadRequest {
                    code: "INVALID_WRAPPED_ENVELOPE",
                    message: format!(
                        "hybrid kem_ciphertext must be exactly {MLKEM768_CIPHERTEXT_LEN} bytes, got {}",
                        ct.len()
                    ),
                });
            }
        }
        (true, None) => {
            return Err(ServerError::BadRequest {
                code: "INVALID_WRAPPED_ENVELOPE",
                message: format!(
                    "hybrid wrap_algorithm `{}` requires a {MLKEM768_CIPHERTEXT_LEN}-byte kem_ciphertext",
                    envelope.wrap_algorithm.as_str()
                ),
            });
        }
    }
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
        "x25519-mlkem768-hkdf-sha256-aes-256-gcm" => {
            Ok(KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm)
        }
        "x25519-mlkem768-hkdf-sha256-chacha20-poly1305" => {
            Ok(KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305)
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
        "x25519-mlkem768-hkdf-sha256-aes-256-gcm" => {
            Ok(KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm)
        }
        "x25519-mlkem768-hkdf-sha256-chacha20-poly1305" => {
            Ok(KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305)
        }
        other => Err(ServerError::BadRequest {
            code: "INVALID_WRAP_ALGORITHM",
            message: format!(
                "unsupported wrap_algorithm `{other}`; expected `x25519-hkdf-sha256-aes-256-gcm`, `x25519-hkdf-sha256-chacha20-poly1305`, `x25519-mlkem768-hkdf-sha256-aes-256-gcm`, or `x25519-mlkem768-hkdf-sha256-chacha20-poly1305`"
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

/// Validates cryptographic structural and lifecycle invariants of a
/// [`WorkspaceWrappedDekRecord`] before persistence (matching the PostgreSQL
/// `CHECK` constraints in migration `0005_workspace_wrapped_file_keys.sql`).
pub fn validate_workspace_wrapped_dek(
    wrapped_dek: &WorkspaceWrappedDekRecord,
) -> Result<(), ServerError> {
    if wrapped_dek.key_version == 0 {
        return Err(ServerError::BadRequest {
            code: "INVALID_KEY_VERSION",
            message: "workspace_wrapped_dek key_version must be >= 1".to_owned(),
        });
    }
    if wrapped_dek.wk_version == 0 {
        return Err(ServerError::BadRequest {
            code: "INVALID_WK_VERSION",
            message: "workspace_wrapped_dek wk_version must be >= 1".to_owned(),
        });
    }
    if is_workspace_manifest_resource_id(wrapped_dek.resource_id.as_str()) {
        return Err(ServerError::BadRequest {
            code: "MANIFEST_REQUIRES_DEVICE_ENVELOPES",
            message: "workspace manifest resources must use per-device X25519 envelopes, not workspace_wrapped_dek".to_owned(),
        });
    }
    if wrapped_dek.wrapped_dek_ciphertext.len() < MIN_WRAPPED_KEY_CIPHERTEXT_LEN {
        return Err(ServerError::BadRequest {
            code: "INVALID_WORKSPACE_WRAPPED_DEK",
            message: format!(
                "wrapped_dek_ciphertext must be at least {MIN_WRAPPED_KEY_CIPHERTEXT_LEN} bytes"
            ),
        });
    }
    if wrapped_dek.aad_context.is_empty() {
        return Err(ServerError::BadRequest {
            code: "INVALID_WORKSPACE_WRAPPED_DEK",
            message: "aad_context must not be empty".to_owned(),
        });
    }
    match (wrapped_dek.status, wrapped_dek.revoked_at) {
        (WrappedEnvelopeStatus::Active, None) | (WrappedEnvelopeStatus::Revoked, Some(_)) => Ok(()),
        (WrappedEnvelopeStatus::Active, Some(_)) => Err(ServerError::BadRequest {
            code: "INVALID_WORKSPACE_WRAPPED_DEK",
            message: "active workspace_wrapped_dek must not have revoked_at set".to_owned(),
        }),
        (WrappedEnvelopeStatus::Revoked, None) => Err(ServerError::BadRequest {
            code: "INVALID_WORKSPACE_WRAPPED_DEK",
            message: "revoked workspace_wrapped_dek must have revoked_at set".to_owned(),
        }),
    }
}

/// Parses a database symmetric `WKEK -> DEK` wrap algorithm string.
pub fn parse_symmetric_wrap_algorithm(raw: &str) -> Result<CipherSuite, ServerError> {
    match raw {
        "aes-256-gcm" => Ok(CipherSuite::Aes256Gcm),
        "chacha20-poly1305" => Ok(CipherSuite::ChaCha20Poly1305),
        other => Err(ServerError::Internal(format!(
            "unknown symmetric wrap_algorithm in database: `{other}`"
        ))),
    }
}

/// Parses a client-supplied symmetric `WKEK -> DEK` wrap algorithm identifier string.
pub fn parse_symmetric_wrap_algorithm_input(raw: &str) -> Result<CipherSuite, ServerError> {
    match raw.trim() {
        "aes-256-gcm" => Ok(CipherSuite::Aes256Gcm),
        "chacha20-poly1305" => Ok(CipherSuite::ChaCha20Poly1305),
        other => Err(ServerError::BadRequest {
            code: "INVALID_WRAP_ALGORITHM",
            message: format!(
                "unsupported symmetric wrap_algorithm `{other}`; expected `aes-256-gcm` or `chacha20-poly1305`"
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

    #[test]
    fn validates_workspace_wrapped_dek_record_and_redacts_debug() {
        let now = Utc::now();
        let valid = WorkspaceWrappedDekRecord {
            wrapped_dek_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new("ws_unit_01").unwrap(),
            resource_id: ResourceId::new("res_doc_01").unwrap(),
            key_version: 1,
            wk_version: 1,
            wrap_algorithm: CipherSuite::Aes256Gcm,
            payload_cipher_suite: CipherSuite::ChaCha20Poly1305,
            nonce: [0xAB; WRAP_NONCE_LEN],
            wrapped_dek_ciphertext: vec![0xCD; MIN_WRAPPED_KEY_CIPHERTEXT_LEN],
            integrity_tag: [0xEF; WRAP_TAG_LEN],
            aad_context: b"canonical-aad".to_vec(),
            status: WrappedEnvelopeStatus::Active,
            created_at: now,
            revoked_at: None,
        };
        assert!(validate_workspace_wrapped_dek(&valid).is_ok());

        // Redacted Debug never prints raw ciphertext/nonce/tag bytes.
        let dbg = format!("{valid:?}");
        assert!(dbg.contains("wrapped_dek_ciphertext_len: 32"));
        assert!(!dbg.contains("205, 205, 205"));

        // Reject manifest resource IDs (both canonical and legacy).
        for manifest_id in ["res_workspace_manifest", "__workspace_manifest__"] {
            let mut bad = valid.clone();
            bad.resource_id = ResourceId::new(manifest_id).unwrap();
            assert!(matches!(
                validate_workspace_wrapped_dek(&bad),
                Err(ServerError::BadRequest {
                    code: "MANIFEST_REQUIRES_DEVICE_ENVELOPES",
                    ..
                })
            ));
        }

        // Reject zero key_version / wk_version / short ciphertext / empty AAD / bad status.
        let mut zero_key_ver = valid.clone();
        zero_key_ver.key_version = 0;
        assert!(validate_workspace_wrapped_dek(&zero_key_ver).is_err());

        let mut zero_wk_ver = valid.clone();
        zero_wk_ver.wk_version = 0;
        assert!(validate_workspace_wrapped_dek(&zero_wk_ver).is_err());

        let mut short_ct = valid.clone();
        short_ct.wrapped_dek_ciphertext = vec![1; 31];
        assert!(validate_workspace_wrapped_dek(&short_ct).is_err());

        let mut empty_aad = valid.clone();
        empty_aad.aad_context.clear();
        assert!(validate_workspace_wrapped_dek(&empty_aad).is_err());

        let mut bad_status = valid;
        bad_status.status = WrappedEnvelopeStatus::Revoked;
        assert!(validate_workspace_wrapped_dek(&bad_status).is_err());

        // Symmetric wrap algorithm parser.
        assert_eq!(
            parse_symmetric_wrap_algorithm_input("aes-256-gcm").unwrap(),
            CipherSuite::Aes256Gcm
        );
        assert_eq!(
            parse_symmetric_wrap_algorithm_input("chacha20-poly1305").unwrap(),
            CipherSuite::ChaCha20Poly1305
        );
        assert!(parse_symmetric_wrap_algorithm_input("x25519-hkdf-sha256-aes-256-gcm").is_err());
    }

    #[test]
    fn hybrid_mlkem768_serde_validation_and_device_compatibility() {
        use veil_core::crypto::{HybridClientKeyPair, MemoryLockPolicy};

        // Explicit serde renames preserve exact hyphenated wire names.
        assert_eq!(
            serde_json::to_string(&DevicePublicKeyAlgorithm::X25519).unwrap(),
            "\"x25519\""
        );
        assert_eq!(
            serde_json::to_string(&DevicePublicKeyAlgorithm::X25519MlKem768).unwrap(),
            "\"x25519-mlkem768\""
        );
        assert_eq!(
            serde_json::from_str::<DevicePublicKeyAlgorithm>("\"x25519-mlkem768\"").unwrap(),
            DevicePublicKeyAlgorithm::X25519MlKem768
        );

        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let mlkem_pk_bytes = kp.public_key().ml_kem_768.as_bytes();
        assert_eq!(
            validate_mlkem768_public_key(mlkem_pk_bytes).unwrap(),
            mlkem_pk_bytes
        );

        let mlkem_b64 = BASE64_STANDARD.encode(mlkem_pk_bytes);
        assert_eq!(
            decode_and_validate_mlkem768_b64(&mlkem_b64).unwrap(),
            mlkem_pk_bytes
        );

        // Wrong length and out-of-range mod-q=3329 coefficients fail closed.
        assert!(validate_mlkem768_public_key(&mlkem_pk_bytes[..1183]).is_err());
        assert!(validate_mlkem768_public_key(&[0xFFu8; MLKEM768_PUBLIC_KEY_LEN]).is_err());

        // Exact 1,088-byte kem_ciphertext check.
        let valid_ct_b64 = BASE64_STANDARD.encode([0x5Au8; MLKEM768_CIPHERTEXT_LEN]);
        assert_eq!(
            decode_and_validate_kem_ciphertext_b64(&valid_ct_b64)
                .unwrap()
                .len(),
            MLKEM768_CIPHERTEXT_LEN
        );
        let short_ct_b64 = BASE64_STANDARD.encode([0x5Au8; MLKEM768_CIPHERTEXT_LEN - 1]);
        assert!(decode_and_validate_kem_ciphertext_b64(&short_ct_b64).is_err());

        // Device vs wrap algorithm compatibility enforces no silent downgrade in both directions.
        assert!(
            validate_envelope_device_algorithm_compatibility(
                DevicePublicKeyAlgorithm::X25519,
                KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm
            )
            .is_ok()
        );
        assert!(
            validate_envelope_device_algorithm_compatibility(
                DevicePublicKeyAlgorithm::X25519MlKem768,
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm
            )
            .is_ok()
        );
        assert!(matches!(
            validate_envelope_device_algorithm_compatibility(
                DevicePublicKeyAlgorithm::X25519,
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm
            ),
            Err(ServerError::BadRequest {
                code: "WRAP_ALGORITHM_DEVICE_MISMATCH",
                ..
            })
        ));
        assert!(matches!(
            validate_envelope_device_algorithm_compatibility(
                DevicePublicKeyAlgorithm::X25519MlKem768,
                KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm
            ),
            Err(ServerError::BadRequest {
                code: "WRAP_ALGORITHM_DEVICE_MISMATCH",
                ..
            })
        ));
    }
}
