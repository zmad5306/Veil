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
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use veil_core::crypto::{
    BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION, CipherSuite, CryptoError, DeviceRosterStatement,
    ED25519_PUBLIC_KEY_LEN as CORE_ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519Signature,
    Ed25519VerifyingKey, KeyWrapAlgorithm, ML_DSA_65_SIGNATURE_LEN, ML_KEM_768_CIPHERTEXT_LEN,
    ML_KEM_768_PUBLIC_KEY_LEN, MlKem768PublicKey, RosterDeviceStatus,
    SignedBlobFreshnessCommitment, SigningAlgorithm, WorkspaceAuthorityRole,
    WorkspaceAuthorityStatement, verify_blob_freshness_commitment,
};
use veil_core::storage::BlobId;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId, is_workspace_manifest_resource_id};
use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret};

use crate::error::ServerError;
use crate::signed_rosters::{AccountRootIdentityRecord, decode_ed25519_sig_b64, decode_hex_32};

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
    /// SHA-256 of exact wire ciphertext at `current_blob_id` (`None` on uncommitted pre-ADR-005 rows).
    pub current_blob_sha256: Option<[u8; 32]>,
    /// SHA-256 of immediately preceding committed ciphertext (`[0u8; 32]` on rev 1 or one-time legacy backfill).
    pub prev_blob_sha256: Option<[u8; 32]>,
    /// Unified monotonic revision (`>= 1`, SQL `DEFAULT 1`).
    ///
    /// CRITICAL ADR-005 §3.5.1 invariant: when `current_blob_sha256.is_none()`, `CapabilityClaims`
    /// and `KeyEnvelopeAccessResponse` MUST emit `current_revision = None` (NEVER `Some(1)`!).
    pub current_revision: u64,
    /// Referenced `workspace_authority_statements.authority_seq` (`>= 1`).
    pub commitment_authority_seq: Option<u64>,
    /// Writer user ID who signed the commitment (`accounts.user_id`).
    pub commitment_signer_user_id: Option<UserId>,
    /// Writer's account root generation (`>= 1`).
    pub commitment_signer_root_generation: Option<u64>,
    /// Writer's device roster sequence (`>= 1`, always device-signed by `DSK_d`).
    pub commitment_signer_roster_seq: Option<u64>,
    /// Writer's signing device ID (`device_public_keys.device_id`).
    pub commitment_signer_device_id: Option<DeviceId>,
    /// Commitment signature algorithm (`ed25519` or Phase-2 `ed25519-mldsa65`).
    pub commitment_signature_algorithm: Option<SigningAlgorithm>,
    /// 64-byte Ed25519 signature over canonical `BlobFreshnessCommitment` transcript.
    pub commitment_signature: Option<[u8; ED25519_SIGNATURE_LEN]>,
    /// Reserved Phase-2 3,309-byte ML-DSA-65 signature (`None` for `ed25519`).
    pub commitment_pq_signature: Option<Vec<u8>>,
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

    /// Returns `true` iff this opaque resource has a persisted `BlobFreshnessCommitment`.
    #[must_use]
    pub const fn is_blob_committed(&self) -> bool {
        self.current_blob_sha256.is_some()
    }

    /// Projects `(current_blob_sha256_hex, current_revision)` enforcing the ADR-005 §3.5.1
    /// Pre-ADR-005 Legacy Row Emission Invariant: whenever `current_blob_sha256` is `None`,
    /// returns `(None, None)` — NEVER emitting the uninitialized Migration `0013` default `Some(1)`.
    #[must_use]
    pub fn capability_freshness_fields(&self) -> (Option<String>, Option<u64>) {
        if let Some(sha) = self.current_blob_sha256 {
            (Some(hex::encode(sha)), Some(self.current_revision))
        } else {
            (None, None)
        }
    }

    /// Projects this resource's persisted `BlobFreshnessCommitment` columns, returning `Ok(None)`
    /// on uncommitted pre-ADR-005 legacy rows and failing closed with `ServerError::Internal` if
    /// a committed row is missing any paired commitment column.
    pub fn blob_commitment(&self) -> Result<Option<BlobCommitmentRecord>, ServerError> {
        let Some(current_blob_sha256) = self.current_blob_sha256 else {
            return Ok(None);
        };
        let prev_blob_sha256 = self.prev_blob_sha256.ok_or_else(|| {
            ServerError::Internal("committed opaque_resource missing prev_blob_sha256".to_owned())
        })?;
        let authority_seq = self.commitment_authority_seq.ok_or_else(|| {
            ServerError::Internal(
                "committed opaque_resource missing commitment_authority_seq".to_owned(),
            )
        })?;
        let signer_user_id = self.commitment_signer_user_id.clone().ok_or_else(|| {
            ServerError::Internal(
                "committed opaque_resource missing commitment_signer_user_id".to_owned(),
            )
        })?;
        let signer_root_generation = self.commitment_signer_root_generation.ok_or_else(|| {
            ServerError::Internal(
                "committed opaque_resource missing commitment_signer_root_generation".to_owned(),
            )
        })?;
        let signer_roster_seq = self.commitment_signer_roster_seq.ok_or_else(|| {
            ServerError::Internal(
                "committed opaque_resource missing commitment_signer_roster_seq".to_owned(),
            )
        })?;
        let signer_device_id = self.commitment_signer_device_id.clone().ok_or_else(|| {
            ServerError::Internal(
                "committed opaque_resource missing commitment_signer_device_id".to_owned(),
            )
        })?;
        let signature_algorithm = self.commitment_signature_algorithm.ok_or_else(|| {
            ServerError::Internal(
                "committed opaque_resource missing commitment_signature_algorithm".to_owned(),
            )
        })?;
        let signature = self.commitment_signature.ok_or_else(|| {
            ServerError::Internal(
                "committed opaque_resource missing commitment_signature".to_owned(),
            )
        })?;
        Ok(Some(BlobCommitmentRecord {
            current_blob_sha256,
            prev_blob_sha256,
            current_revision: self.current_revision,
            authority_seq,
            signer_user_id,
            signer_root_generation,
            signer_roster_seq,
            signer_device_id,
            signature_algorithm,
            signature,
            pq_signature: self.commitment_pq_signature.clone(),
        }))
    }

    /// Atomically applies a verified [`BlobCommitmentSubmission`] and authoritative
    /// `prev_blob_sha256` onto this [`OpaqueResourceRecord`].
    pub fn apply_blob_commitment(
        &mut self,
        prev_blob_sha256: [u8; 32],
        submission: &BlobCommitmentSubmission,
    ) {
        self.current_blob_sha256 = Some(submission.blob_sha256);
        self.prev_blob_sha256 = Some(prev_blob_sha256);
        self.current_revision = submission.revision;
        self.commitment_authority_seq = Some(submission.authority_seq);
        self.commitment_signer_user_id = Some(submission.signer_user_id.clone());
        self.commitment_signer_root_generation = Some(submission.signer_root_generation);
        self.commitment_signer_roster_seq = Some(submission.signer_roster_seq);
        self.commitment_signer_device_id = Some(submission.signer_device_id.clone());
        self.commitment_signature_algorithm = Some(submission.signature_algorithm);
        self.commitment_signature = Some(submission.signature);
        self.commitment_pq_signature
            .clone_from(&submission.pq_signature);
    }
}

/// Projected snapshot of a committed resource's `BlobFreshnessCommitment` columns (ADR-005 §3.5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobCommitmentRecord {
    /// SHA-256 of the exact ciphertext stored at `current_blob_id`.
    pub current_blob_sha256: [u8; 32],
    /// SHA-256 of the immediately preceding committed ciphertext (`[0u8; 32]` on rev 1 or backfill).
    pub prev_blob_sha256: [u8; 32],
    /// Unified monotonic revision (`>= 1`).
    pub current_revision: u64,
    /// Referenced `workspace_authority_statements.authority_seq` (`>= 1`).
    pub authority_seq: u64,
    /// Writer user ID who signed the commitment.
    pub signer_user_id: UserId,
    /// Writer's account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Writer's device roster sequence (`>= 1`).
    pub signer_roster_seq: u64,
    /// Writer's signing device ID.
    pub signer_device_id: DeviceId,
    /// Signature algorithm (`ed25519` in Phase 1).
    pub signature_algorithm: SigningAlgorithm,
    /// Raw 64-byte Ed25519 signature over canonical `BlobFreshnessCommitment` transcript.
    pub signature: [u8; ED25519_SIGNATURE_LEN],
    /// Reserved Phase-2 ML-DSA-65 signature (`None` for `ed25519`).
    pub pq_signature: Option<Vec<u8>>,
}

/// Verified input for attaching a `BlobFreshnessCommitment` on resource create
/// (`POST .../envelopes`) or key rotation (`POST /v1/keys/rotate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobCommitmentSubmission {
    /// Expected current revision before rotation (`None` on create or one-time legacy backfill;
    /// `Some(rev)` when rotating an already-committed resource).
    pub expected_revision: Option<u64>,
    /// Target revision (`1` on create; `old + 1` on committed rotate; `>= 1` on legacy backfill).
    pub revision: u64,
    /// SHA-256 of the newly staged ciphertext blob.
    pub blob_sha256: [u8; 32],
    /// Referenced `workspace_authority_statements.authority_seq` (`>= 1`).
    pub authority_seq: u64,
    /// Authenticated caller user ID (`claims.user_id`).
    pub signer_user_id: UserId,
    /// Signer's account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Signer's device roster sequence (`>= 1`).
    pub signer_roster_seq: u64,
    /// DPoP-authenticated caller device ID (`pop.device.device_id`).
    pub signer_device_id: DeviceId,
    /// Signature algorithm (`Ed25519` in Phase 1).
    pub signature_algorithm: SigningAlgorithm,
    /// Raw 64-byte Ed25519 signature over canonical `BlobFreshnessCommitment` transcript.
    pub signature: [u8; ED25519_SIGNATURE_LEN],
    /// Optional Phase-2 ML-DSA-65 signature (`None` in Phase 1).
    pub pq_signature: Option<Vec<u8>>,
}

/// Atomic CAS input for `KeyVaultStore::commit_resource_blob`
/// (`POST /v1/workspaces/{workspace_id}/resources/{resource_id}/commitment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitResourceBlobInput {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Target resource identifier (document or workspace manifest).
    pub resource_id: ResourceId,
    /// Expected current `opaque_resources.current_blob_id` (`409 COMMITMENT_CONFLICT` on mismatch).
    pub expected_blob_id: BlobId,
    /// Expected current `opaque_resources.current_key_version` (`409 COMMITMENT_CONFLICT` on mismatch).
    pub expected_key_version: u32,
    /// Expected current `opaque_resources.current_blob_sha256` (`Some` iff committed; `None` iff legacy backfill).
    pub expected_blob_sha256: Option<[u8; 32]>,
    /// Expected current `opaque_resources.current_revision` (`Some` iff committed; `None` iff legacy backfill).
    pub expected_revision: Option<u64>,
    /// Newly staged immutable blob identifier in blind storage.
    pub new_blob_id: BlobId,
    /// SHA-256 of the newly staged wire ciphertext.
    pub new_blob_sha256: [u8; 32],
    /// Target monotonic revision (`old + 1` on committed rows; `>= 1` on legacy backfill).
    pub new_revision: u64,
    /// Referenced `workspace_authority_statements.authority_seq` (`>= 1`).
    pub authority_seq: u64,
    /// Authenticated caller user ID (`claims.user_id`).
    pub signer_user_id: UserId,
    /// Signer's account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Signer's device roster sequence (`>= 1`).
    pub signer_roster_seq: u64,
    /// DPoP-authenticated caller device ID (`pop.device.device_id`).
    pub signer_device_id: DeviceId,
    /// Signature algorithm (`Ed25519` in Phase 1).
    pub signature_algorithm: SigningAlgorithm,
    /// Raw 64-byte Ed25519 signature over canonical `BlobFreshnessCommitment` transcript.
    pub signature: [u8; ED25519_SIGNATURE_LEN],
    /// Optional Phase-2 ML-DSA-65 signature (`None` in Phase 1).
    pub pq_signature: Option<Vec<u8>>,
    /// Whether to reject writes when the workspace WKEK epoch is marked `stale`
    /// (`VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION`).
    pub enforce_stale_wkek: bool,
    /// Server commit timestamp.
    pub now: DateTime<Utc>,
}

impl CommitResourceBlobInput {
    /// Projects this CAS input as a [`BlobCommitmentSubmission`] for shared verification helpers.
    #[must_use]
    pub fn as_submission(&self) -> BlobCommitmentSubmission {
        BlobCommitmentSubmission {
            expected_revision: self.expected_revision,
            revision: self.new_revision,
            blob_sha256: self.new_blob_sha256,
            authority_seq: self.authority_seq,
            signer_user_id: self.signer_user_id.clone(),
            signer_root_generation: self.signer_root_generation,
            signer_roster_seq: self.signer_roster_seq,
            signer_device_id: self.signer_device_id.clone(),
            signature_algorithm: self.signature_algorithm,
            signature: self.signature,
            pq_signature: self.pq_signature.clone(),
        }
    }
}

/// Atomic rolling-compatibility CAS input for `KeyVaultStore::commit_resource_blob_legacy_unsigned`
/// (`POST /v1/workspaces/{workspace_id}/resources/{resource_id}/commitment` without commitment fields).
///
/// Strictly permitted ONLY when `VEIL_REQUIRE_BLOB_COMMITMENTS=false`, `VEIL_REQUIRE_SIGNED_ROSTERS=false`,
/// the workspace has ZERO `WorkspaceAuthorityStatement` rows, and `opaque_resources.current_blob_sha256 IS NULL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitResourceBlobLegacyCasInput {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Target resource identifier (document or workspace manifest).
    pub resource_id: ResourceId,
    /// Expected current `opaque_resources.current_blob_id` (`409 COMMITMENT_CONFLICT` on mismatch).
    pub expected_blob_id: BlobId,
    /// Expected current `opaque_resources.current_key_version` (`409 COMMITMENT_CONFLICT` on mismatch).
    pub expected_key_version: u32,
    /// Newly staged immutable blob identifier in blind storage.
    pub new_blob_id: BlobId,
    /// Whether to reject writes when the workspace WKEK epoch is marked `stale`
    /// (`VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION`).
    pub enforce_stale_wkek: bool,
    /// Server commit timestamp.
    pub now: DateTime<Utc>,
}

/// Validates that an [`OpaqueResourceRecord`]'s 11 Migration `0013` commitment columns
/// satisfy `chk_opaque_resources_commitment_consistency` and all positive-bound `CHECK` constraints.
pub fn validate_opaque_resource_commitment_state(
    resource: &OpaqueResourceRecord,
) -> Result<(), ServerError> {
    if resource.current_revision == 0 || i64::try_from(resource.current_revision).is_err() {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "current_revision must be >= 1 and fit in 64-bit signed integer".to_owned(),
        });
    }
    if resource.current_blob_sha256.is_none() {
        if resource.prev_blob_sha256.is_some()
            || resource.commitment_authority_seq.is_some()
            || resource.commitment_signer_user_id.is_some()
            || resource.commitment_signer_root_generation.is_some()
            || resource.commitment_signer_roster_seq.is_some()
            || resource.commitment_signer_device_id.is_some()
            || resource.commitment_signature_algorithm.is_some()
            || resource.commitment_signature.is_some()
            || resource.commitment_pq_signature.is_some()
        {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: "uncommitted opaque_resource must have all commitment columns null"
                    .to_owned(),
            });
        }
        return Ok(());
    }

    let (
        Some(_prev_sha),
        Some(auth_seq),
        Some(_signer_uid),
        Some(root_gen),
        Some(roster_seq),
        Some(_signer_dev),
        Some(sig_alg),
        Some(_sig),
    ) = (
        resource.prev_blob_sha256,
        resource.commitment_authority_seq,
        resource.commitment_signer_user_id.as_ref(),
        resource.commitment_signer_root_generation,
        resource.commitment_signer_roster_seq,
        resource.commitment_signer_device_id.as_ref(),
        resource.commitment_signature_algorithm,
        resource.commitment_signature,
    )
    else {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "committed opaque_resource requires all commitment columns to be present"
                .to_owned(),
        });
    };

    if auth_seq == 0 || i64::try_from(auth_seq).is_err() {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "commitment_authority_seq must be >= 1 and fit in 64-bit signed integer"
                .to_owned(),
        });
    }
    if root_gen == 0 || i64::try_from(root_gen).is_err() {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message:
                "commitment_signer_root_generation must be >= 1 and fit in 64-bit signed integer"
                    .to_owned(),
        });
    }
    if roster_seq == 0 || i64::try_from(roster_seq).is_err() {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "commitment_signer_roster_seq must be >= 1 and fit in 64-bit signed integer"
                .to_owned(),
        });
    }

    match (sig_alg, resource.commitment_pq_signature.as_deref()) {
        (SigningAlgorithm::Ed25519, None) => Ok(()),
        (SigningAlgorithm::Ed25519MlDsa65, Some(pq)) if pq.len() == ML_DSA_65_SIGNATURE_LEN => {
            Ok(())
        }
        (SigningAlgorithm::Ed25519, Some(_)) => Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "commitment_pq_signature must be null when commitment_signature_algorithm is `ed25519`".to_owned(),
        }),
        (SigningAlgorithm::Ed25519MlDsa65, _) => Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: format!(
                "commitment_pq_signature must be exactly {ML_DSA_65_SIGNATURE_LEN} bytes for `ed25519-mldsa65`"
            ),
        }),
    }
}

/// Decodes a 64-character hex SHA-256 blob digest, mapping errors to `400 BLOB_COMMITMENT_INVALID`.
pub fn decode_blob_sha256_hex(raw: &str, field: &str) -> Result<[u8; 32], ServerError> {
    decode_hex_32(raw, field, "BLOB_COMMITMENT_INVALID")
}

/// Decodes a standard Base64-encoded 64-byte Ed25519 `BlobFreshnessCommitment` signature,
/// mapping errors to `400 BLOB_COMMITMENT_INVALID`.
pub fn decode_blob_commitment_signature_b64(
    raw: &str,
) -> Result<[u8; ED25519_SIGNATURE_LEN], ServerError> {
    Ok(*decode_ed25519_sig_b64(raw, "BLOB_COMMITMENT_INVALID")?.as_bytes())
}

/// Parses and Phase-1 validates a `BlobFreshnessCommitment` signature algorithm and optional
/// PQ signature field, failing closed with `400 BLOB_COMMITMENT_INVALID` on Phase-2 `ed25519-mldsa65`
/// or non-null `commitment_pq_signature_b64`.
pub fn parse_blob_commitment_algorithm(
    raw_alg: &str,
    raw_pq_sig_b64: Option<&str>,
) -> Result<(SigningAlgorithm, Option<Vec<u8>>), ServerError> {
    let alg =
        SigningAlgorithm::from_str_name(raw_alg.trim()).map_err(|err| ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: format!("unsupported commitment_signature_algorithm: {err}"),
        })?;
    alg.ensure_phase1_supported()
        .map_err(|err| ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: err.to_string(),
        })?;
    if let Some(raw_pq) = raw_pq_sig_b64 {
        let decoded =
            BASE64_STANDARD
                .decode(raw_pq.trim())
                .map_err(|_| ServerError::BadRequest {
                    code: "BLOB_COMMITMENT_INVALID",
                    message: "commitment_pq_signature_b64 is not valid standard Base64".to_owned(),
                })?;
        if decoded.len() != ML_DSA_65_SIGNATURE_LEN {
            return Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                message: format!(
                    "commitment_pq_signature must be exactly {ML_DSA_65_SIGNATURE_LEN} bytes"
                ),
            });
        }
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message:
                "commitment_pq_signature_b64 must be omitted when commitment_signature_algorithm is `ed25519`"
                    .to_owned(),
        });
    }
    Ok((alg, None))
}

fn ct_eq_32_keys(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

fn ct_eq_slice_keys(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn map_blob_commitment_crypto_err(err: &CryptoError) -> ServerError {
    ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: err.to_string(),
    }
}

/// Evaluates ADR-005 §3.5.2 normal vs one-time legacy backfill CAS transition rules for
/// `POST /v1/workspaces/{ws}/resources/{res}/commitment` and `POST /v1/keys/rotate`.
///
/// Returns the authoritative `prev_blob_sha256` that the commitment MUST bind (`old_sha256` on
/// already-committed rows, `[0u8; 32]` on one-time legacy backfill).
///
/// When `check_expected_sha256` is `true` (used by `/commitment`), also enforces
/// `expected_blob_sha256 == Some(old_sha256)` on committed rows and `expected_blob_sha256.is_none()`
/// on legacy rows.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn evaluate_blob_commitment_transition(
    old_blob_sha256: Option<[u8; 32]>,
    old_revision: u64,
    old_authority_seq: Option<u64>,
    expected_blob_sha256: Option<[u8; 32]>,
    expected_revision: Option<u64>,
    new_revision: u64,
    new_authority_seq: u64,
    check_expected_sha256: bool,
) -> Result<[u8; 32], ServerError> {
    if new_revision == 0 || i64::try_from(new_revision).is_err() {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "new_revision must be >= 1 and fit in 64-bit signed integer".to_owned(),
        });
    }
    if new_authority_seq == 0 || i64::try_from(new_authority_seq).is_err() {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "commitment_authority_seq must be >= 1 and fit in 64-bit signed integer"
                .to_owned(),
        });
    }
    if let Some(exp_rev) = expected_revision
        && (exp_rev == 0 || i64::try_from(exp_rev).is_err())
    {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message:
                "expected_revision must be >= 1 and fit in 64-bit signed integer when provided"
                    .to_owned(),
        });
    }

    if let Some(old_sha) = old_blob_sha256 {
        // Normal committed row: strict CAS on sha256 (when requested), expected_revision,
        // new_revision == old + 1, and monotonic commitment_authority_seq >= old.
        if check_expected_sha256 {
            let Some(exp_sha) = expected_blob_sha256 else {
                return Err(ServerError::Conflict {
                    code: "COMMITMENT_CONFLICT",
                    message:
                        "expected_blob_sha256_hex is required when updating an already-committed resource"
                            .to_owned(),
                });
            };
            if !ct_eq_32_keys(&exp_sha, &old_sha) {
                return Err(ServerError::Conflict {
                    code: "COMMITMENT_CONFLICT",
                    message: "expected_blob_sha256_hex does not match server's current_blob_sha256"
                        .to_owned(),
                });
            }
        }
        let Some(exp_rev) = expected_revision else {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message:
                    "expected_revision is required when updating an already-committed resource"
                        .to_owned(),
            });
        };
        if exp_rev != old_revision {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "expected_revision {exp_rev} does not match server's current_revision {old_revision}"
                ),
            });
        }
        let next_rev = old_revision
            .checked_add(1)
            .ok_or_else(|| ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: "current_revision overflow".to_owned(),
            })?;
        if new_revision != next_rev {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "new_revision {new_revision} must equal current_revision + 1 ({next_rev})"
                ),
            });
        }
        let old_auth = old_authority_seq.ok_or_else(|| {
            ServerError::Internal(
                "committed opaque_resource missing commitment_authority_seq".to_owned(),
            )
        })?;
        if new_authority_seq < old_auth {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message: format!(
                    "commitment_authority_seq {new_authority_seq} cannot regress below committed authority_seq {old_auth}"
                ),
            });
        }
        Ok(old_sha)
    } else {
        // One-time legacy backfill on pre-ADR-005 row (`current_blob_sha256 IS NULL`):
        // client MUST omit `expected_blob_sha256_hex` and `expected_revision`, and bind `prev = [0u8; 32]`.
        if check_expected_sha256 && expected_blob_sha256.is_some() {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message:
                    "expected_blob_sha256_hex must be omitted for one-time legacy commitment backfill"
                        .to_owned(),
            });
        }
        if expected_revision.is_some() {
            return Err(ServerError::Conflict {
                code: "COMMITMENT_CONFLICT",
                message:
                    "expected_revision must be omitted for one-time legacy commitment backfill"
                        .to_owned(),
            });
        }
        Ok([0u8; 32])
    }
}

/// Resolves the authorized active device signing verifying key (`DPK_d`) for a
/// `BlobFreshnessCommitment` against `authority_stmt`, `latest_authority_stmt`,
/// `signer_root`, `signer_roster_at_seq`, `signer_latest_roster`, and `signer_db_device`
/// (ADR-005 §3.5.1–§3.5.2).
///
/// Role policy:
/// - `require_admin_or_owner = true` (manifest create & manifest key-version bump):
///   requires `Owner` or `Admin` in BOTH `authority_stmt` and `latest_authority_stmt`.
/// - `require_admin_or_owner = false` (non-manifest docs & same-key manifest `/commitment`):
///   requires `Owner`, `Admin`, or `Editor` — STRICTLY rejecting `Viewer` with `403 Forbidden`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn resolve_blob_commitment_signer_vk(
    submission: &BlobCommitmentSubmission,
    require_admin_or_owner: bool,
    authority_stmt: &WorkspaceAuthorityStatement,
    latest_authority_stmt: &WorkspaceAuthorityStatement,
    signer_root: Option<&AccountRootIdentityRecord>,
    signer_roster_at_seq: Option<&DeviceRosterStatement>,
    signer_latest_roster: Option<&DeviceRosterStatement>,
    signer_db_device: Option<&DevicePublicKeyRecord>,
) -> Result<Ed25519VerifyingKey, ServerError> {
    if submission.authority_seq == 0
        || i64::try_from(submission.authority_seq).is_err()
        || submission.signer_root_generation == 0
        || i64::try_from(submission.signer_root_generation).is_err()
        || submission.signer_roster_seq == 0
        || i64::try_from(submission.signer_roster_seq).is_err()
    {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "BlobFreshnessCommitment requires commitment_authority_seq, signer_root_generation, and signer_roster_seq >= 1 and within 64-bit signed integer range"
                .to_owned(),
        });
    }

    let role_allowed = |role: WorkspaceAuthorityRole| -> bool {
        if require_admin_or_owner {
            matches!(
                role,
                WorkspaceAuthorityRole::Owner | WorkspaceAuthorityRole::Admin
            )
        } else {
            matches!(
                role,
                WorkspaceAuthorityRole::Owner
                    | WorkspaceAuthorityRole::Admin
                    | WorkspaceAuthorityRole::Editor
            )
        }
    };

    let role_err_msg = if require_admin_or_owner {
        "only workspace owners or admins may sign manifest key-epoch blob commitments"
    } else {
        "blob commitment signer must hold a write-capable role (owner, admin, or editor); viewers cannot sign blob commitments"
    };

    let member = authority_stmt
        .members
        .iter()
        .find(|m| m.user_id == submission.signer_user_id.as_str())
        .ok_or_else(|| {
            ServerError::Forbidden(
                "blob commitment signer is not a member in the referenced workspace authority statement"
                    .to_owned(),
            )
        })?;
    if !role_allowed(member.role) {
        return Err(ServerError::Forbidden(role_err_msg.to_owned()));
    }

    let latest_member = latest_authority_stmt
        .members
        .iter()
        .find(|m| m.user_id == submission.signer_user_id.as_str())
        .ok_or_else(|| {
            ServerError::Forbidden(
                "blob commitment signer is no longer a member in the latest workspace authority statement"
                    .to_owned(),
            )
        })?;
    if !role_allowed(latest_member.role) {
        return Err(ServerError::Forbidden(role_err_msg.to_owned()));
    }
    if !ct_eq_slice_keys(&latest_member.member_root_pk, &member.member_root_pk) {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "blob commitment signer member_root_pk has been superseded in the latest workspace authority statement"
                .to_owned(),
        });
    }

    let signer_root = signer_root.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: "blob commitment signer does not have an active registered root identity"
            .to_owned(),
    })?;
    if submission.signer_root_generation != signer_root.root_generation {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: format!(
                "commitment_signer_root_generation {} does not match signer's active root_generation {}",
                submission.signer_root_generation, signer_root.root_generation
            ),
        });
    }
    if !ct_eq_slice_keys(&signer_root.root_signing_pk_ed25519, &member.member_root_pk) {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "blob commitment signer member_root_pk does not match signer's active registered root identity"
                .to_owned(),
        });
    }

    let db_dev = signer_db_device.ok_or(ServerError::DpopDeviceRevoked)?;
    if db_dev.user_id != submission.signer_user_id || db_dev.status != DeviceKeyStatus::Active {
        return Err(ServerError::DpopDeviceRevoked);
    }
    let Some(db_dpk) = db_dev.public_key_ed25519.as_ref() else {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "signer device lacks an enrolled Ed25519 signing key".to_owned(),
        });
    };

    let roster_stmt = signer_roster_at_seq.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: "referenced signer device roster statement not found".to_owned(),
    })?;
    if !ct_eq_slice_keys(&roster_stmt.root_pk, &member.member_root_pk) {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "signer device roster root_pk does not match member_root_pk pinned in workspace authority"
                .to_owned(),
        });
    }
    let entry = roster_stmt
        .entries
        .iter()
        .find(|e| e.device_id == submission.signer_device_id.as_str())
        .ok_or_else(|| ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "signer_device_id not present in referenced signer device roster".to_owned(),
        })?;
    if entry.status != RosterDeviceStatus::Active {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "signer_device_id is not active in referenced signer device roster".to_owned(),
        });
    }

    let latest_roster = signer_latest_roster.ok_or_else(|| ServerError::BadRequest {
        code: "BLOB_COMMITMENT_INVALID",
        message: "signer latest device roster not found".to_owned(),
    })?;
    if !ct_eq_slice_keys(&latest_roster.root_pk, &member.member_root_pk) {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "signer latest device roster root_pk does not match workspace authority member_root_pk"
                .to_owned(),
        });
    }
    let latest_entry = latest_roster
        .entries
        .iter()
        .find(|e| e.device_id == submission.signer_device_id.as_str())
        .ok_or_else(|| ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "signer_device_id not present in signer's latest device roster".to_owned(),
        })?;
    if latest_entry.status != RosterDeviceStatus::Active {
        return Err(ServerError::DpopDeviceRevoked);
    }

    if !ct_eq_32_keys(db_dpk, &entry.device_signing_pk)
        || !ct_eq_32_keys(db_dpk, &latest_entry.device_signing_pk)
    {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message: "signer_device_id Ed25519 key mismatch between DB and device roster"
                .to_owned(),
        });
    }

    entry
        .device_verifying_key()
        .map_err(|err| map_blob_commitment_crypto_err(&err))
}

/// Resolves the authorized signer's active `DPK_d` and verifies the canonical
/// `BlobFreshnessCommitment` Ed25519 signature via strict `verify_strict`.
#[allow(clippy::too_many_arguments)]
pub fn verify_blob_commitment_cryptographic_binding(
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    key_version: u32,
    blob_id: &BlobId,
    prev_blob_sha256: [u8; 32],
    submission: &BlobCommitmentSubmission,
    require_admin_or_owner: bool,
    authority_stmt: &WorkspaceAuthorityStatement,
    latest_authority_stmt: &WorkspaceAuthorityStatement,
    signer_root: Option<&AccountRootIdentityRecord>,
    signer_roster_at_seq: Option<&DeviceRosterStatement>,
    signer_latest_roster: Option<&DeviceRosterStatement>,
    signer_db_device: Option<&DevicePublicKeyRecord>,
) -> Result<(), ServerError> {
    if submission.revision == 0 || i64::try_from(submission.revision).is_err() {
        return Err(ServerError::BadRequest {
            code: "BLOB_COMMITMENT_INVALID",
            message:
                "BlobFreshnessCommitment revision must be >= 1 and fit in 64-bit signed integer"
                    .to_owned(),
        });
    }
    submission
        .signature_algorithm
        .ensure_phase1_supported()
        .map_err(|err| map_blob_commitment_crypto_err(&err))?;

    let signer_vk = resolve_blob_commitment_signer_vk(
        submission,
        require_admin_or_owner,
        authority_stmt,
        latest_authority_stmt,
        signer_root,
        signer_roster_at_seq,
        signer_latest_roster,
        signer_db_device,
    )?;

    let signed = SignedBlobFreshnessCommitment {
        format_version: BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION,
        signature_algorithm: submission.signature_algorithm,
        workspace_id: workspace_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        key_version,
        revision: submission.revision,
        blob_id: blob_id.as_str().to_owned(),
        blob_sha256: submission.blob_sha256,
        prev_blob_sha256,
        authority_seq: submission.authority_seq,
        signer_user_id: submission.signer_user_id.as_str().to_owned(),
        signer_root_generation: submission.signer_root_generation,
        signer_roster_seq: submission.signer_roster_seq,
        signer_device_id: submission.signer_device_id.as_str().to_owned(),
        signature: Ed25519Signature::from_bytes(submission.signature),
        pq_signature: submission.pq_signature.clone(),
    };

    verify_blob_freshness_commitment(&signed, &signer_vk)
        .map_err(|err| map_blob_commitment_crypto_err(&err))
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

    #[test]
    fn opaque_resource_commitment_state_and_legacy_emission_invariant() {
        let now = Utc::now();
        let legacy = OpaqueResourceRecord {
            workspace_id: WorkspaceId::new("ws_leg").unwrap(),
            resource_id: ResourceId::new("res_workspace_manifest").unwrap(),
            current_blob_id: BlobId::new("blob_legacy_01").unwrap(),
            current_key_version: 1,
            classification_tags: vec![],
            created_by: UserId::new("usr_owner").unwrap(),
            created_at: now,
            updated_at: now,
            wkek_epoch_status: WkekEpochStatus::Active,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            current_blob_sha256: None,
            prev_blob_sha256: None,
            current_revision: 1,
            commitment_authority_seq: None,
            commitment_signer_user_id: None,
            commitment_signer_root_generation: None,
            commitment_signer_roster_seq: None,
            commitment_signer_device_id: None,
            commitment_signature_algorithm: None,
            commitment_signature: None,
            commitment_pq_signature: None,
        };
        assert!(validate_opaque_resource_commitment_state(&legacy).is_ok());
        assert!(!legacy.is_blob_committed());
        // Pre-ADR-005 legacy row MUST emit (None, None), NEVER (None, Some(1))!
        assert_eq!(legacy.capability_freshness_fields(), (None, None));
        assert!(legacy.blob_commitment().unwrap().is_none());

        // Partial commitment columns MUST fail validation.
        let mut partial = legacy.clone();
        partial.commitment_authority_seq = Some(1);
        assert!(matches!(
            validate_opaque_resource_commitment_state(&partial),
            Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                ..
            })
        ));

        // Fully committed row passes validation and projects both sha256 & revision.
        let mut committed = legacy;
        committed.current_blob_sha256 = Some([0xAB; 32]);
        committed.prev_blob_sha256 = Some([0x00; 32]);
        committed.current_revision = 7;
        committed.commitment_authority_seq = Some(2);
        committed.commitment_signer_user_id = Some(UserId::new("usr_owner").unwrap());
        committed.commitment_signer_root_generation = Some(1);
        committed.commitment_signer_roster_seq = Some(1);
        committed.commitment_signer_device_id = Some(DeviceId::new("dev_owner_1").unwrap());
        committed.commitment_signature_algorithm = Some(SigningAlgorithm::Ed25519);
        committed.commitment_signature = Some([0xCD; ED25519_SIGNATURE_LEN]);
        assert!(validate_opaque_resource_commitment_state(&committed).is_ok());
        assert!(committed.is_blob_committed());
        assert_eq!(
            committed.capability_freshness_fields(),
            (Some("ab".repeat(32)), Some(7))
        );
        assert_eq!(
            committed
                .blob_commitment()
                .unwrap()
                .unwrap()
                .current_revision,
            7
        );

        // Non-null pq_signature under ed25519 MUST fail.
        let mut bad_pq = committed;
        bad_pq.commitment_pq_signature = Some(vec![0x11; ML_DSA_65_SIGNATURE_LEN]);
        assert!(matches!(
            validate_opaque_resource_commitment_state(&bad_pq),
            Err(ServerError::BadRequest {
                code: "BLOB_COMMITMENT_INVALID",
                ..
            })
        ));
    }
}
