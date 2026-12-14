//! Canonical binary transcript codecs, domain-separated hashes, and strict verifiers for
//! ADR-005 Pillar 1 (`DeviceRosterStatement`, §3.1.3) and Pillar 2
//! (`WorkspaceAuthorityStatement`, §3.2.1).
//!
//! # Security Properties
//! - Deterministic big-endian binary transcripts with `u64 BE` length prefixes (zero JSON
//!   canonicalization ambiguity across Rust, Kotlin, and Swift clients).
//! - Strict RFC 8032 Ed25519 signature verification via [`Ed25519VerifyingKey::verify_strict`]
//!   (rejecting weak/small-order keys, non-canonical `y >= 2^255 - 19`, and malleable `S >= L`).
//! - Constant-time hash and public-key equality checks via [`subtle::ConstantTimeEq`].
//! - Bounded cursor decoding preventing OOM amplification from crafted count fields.

use core::cmp::Ordering;
use core::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::envelope::{
    MlKem768PublicKey, X25519_PUBLIC_KEY_LEN, X25519PublicKey, append_len_prefixed,
    validate_x25519_public_key_contributory,
};
use crate::error::CryptoError;
use crate::signing::{
    ED25519_PUBLIC_KEY_LEN, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey,
    RosterKemAlgorithm, SigningAlgorithm, validate_kem_mlkem_key,
};

/// Canonical transcript format version for [`DeviceRosterStatement`] (ADR-005 §3.1.3).
pub const DEVICE_ROSTER_FORMAT_VERSION: u16 = 1;

/// Canonical transcript format version for [`WorkspaceAuthorityStatement`] (ADR-005 §3.2.1).
pub const WORKSPACE_AUTHORITY_FORMAT_VERSION: u16 = 1;

/// Verbatim domain separator for [`DeviceRosterStatement`] signing transcripts (ADR-005 §2.3, §3.1.3).
pub const DEVICE_ROSTER_STATEMENT_DOMAIN: &[u8] = b"veil-v1-device-roster-statement\0";

/// Verbatim domain separator for [`DeviceRosterStatement`] `statement_hash` chain links (ADR-005 §2.3, §3.1.3).
pub const DEVICE_ROSTER_HASH_DOMAIN: &[u8] = b"veil-v1-device-roster-hash\0";

/// Verbatim domain separator for [`WorkspaceAuthorityStatement`] signing transcripts (ADR-005 §2.3, §3.2.1).
pub const WORKSPACE_AUTHORITY_STATEMENT_DOMAIN: &[u8] = b"veil-v1-workspace-authority-statement\0";

/// Verbatim domain separator for [`WorkspaceAuthorityStatement`] `authority_statement_hash` chain links (ADR-005 §2.3, §3.2.1).
pub const WORKSPACE_AUTHORITY_HASH_DOMAIN: &[u8] = b"veil-v1-workspace-authority-hash\0";

/// Minimum encoded byte size of a single valid [`DeviceRosterEntry`]:
/// `8 (device_id len) + 1 (non-empty device_id) + 1 (status) + 1 (kem_alg) + 32 (x25519)`
/// `+ 8 (mlkem len) + 32 (device_signing_pk) + 8 (enrolled_at) + 1 (revoked_at tag) = 92`.
const MIN_ROSTER_ENTRY_ENCODED_LEN: u64 = 92;

/// Minimum encoded byte size of a single valid [`WorkspaceAuthorityMember`]:
/// `8 (user_id len) + 1 (non-empty user_id) + 1 (role) + 8 (pk len) + 32 (ed25519 pk) = 50`.
const MIN_AUTHORITY_MEMBER_ENCODED_LEN: u64 = 50;

/// Device status permitted inside a signed [`DeviceRosterStatement`] (ADR-005 §3.1.3).
///
/// `pending_approval` devices NEVER appear inside a signed device roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RosterDeviceStatus {
    /// Approved active device authorized for key wrapping and `DPoP` authentication.
    Active = 1,
    /// Permanently revoked device tombstone (immutable across all future `roster_seq` values).
    Revoked = 2,
}

impl RosterDeviceStatus {
    /// Returns the canonical wire-format status identifier (`1` or `2`).
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        self as u8
    }

    /// Returns the canonical lowercase ASCII status label (`"active"` or `"revoked"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    /// Parses a [`RosterDeviceStatus`] from its canonical wire identifier.
    pub fn from_wire_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::Active),
            2 => Ok(Self::Revoked),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported roster device status wire id {other}"
            ))),
        }
    }

    /// Parses a [`RosterDeviceStatus`] from its canonical lowercase ASCII label.
    pub fn from_str_name(name: &str) -> Result<Self, CryptoError> {
        match name {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported roster device status `{other}`"
            ))),
        }
    }
}

impl fmt::Display for RosterDeviceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single device entry committed inside a signed [`DeviceRosterStatement`] (ADR-005 §3.1.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRosterEntry {
    /// Opaque device identifier (non-empty UTF-8).
    pub device_id: String,
    /// Lifecycle status (`Active` or permanently immutable `Revoked` tombstone).
    pub status: RosterDeviceStatus,
    /// Device KEM algorithm (`X25519` or `X25519MlKem768`).
    pub kem_algorithm: RosterKemAlgorithm,
    /// Raw 32-byte X25519 public key.
    pub public_key_x25519: [u8; X25519_PUBLIC_KEY_LEN],
    /// Empty (`0B`) iff `X25519`; exact `1,184B` canonical FIPS 203 ML-KEM-768 key iff `X25519MlKem768`.
    pub public_key_mlkem: Vec<u8>,
    /// Raw 32-byte RFC 8032 Ed25519 device signing public key (`DPK_d`).
    pub device_signing_pk: [u8; ED25519_PUBLIC_KEY_LEN],
    /// UTC Unix seconds when the device was enrolled.
    pub enrolled_at: i64,
    /// UTC Unix seconds when the device was revoked (`None` iff `Active`, `Some(ts)` iff `Revoked`).
    pub revoked_at: Option<i64>,
}

impl DeviceRosterEntry {
    /// Returns this entry's X25519 public key wrapper.
    #[must_use]
    pub const fn x25519_public_key(&self) -> X25519PublicKey {
        X25519PublicKey::from_bytes(self.public_key_x25519)
    }

    /// Validates and returns this entry's optional FIPS 203 ML-KEM-768 public key.
    pub fn mlkem_public_key(&self) -> Result<Option<MlKem768PublicKey>, CryptoError> {
        validate_kem_mlkem_key(self.kem_algorithm, &self.public_key_mlkem)?;
        match self.kem_algorithm {
            RosterKemAlgorithm::X25519 => Ok(None),
            RosterKemAlgorithm::X25519MlKem768 => {
                MlKem768PublicKey::try_from_slice(&self.public_key_mlkem).map(Some)
            }
        }
    }

    /// Validates and returns this entry's canonical non-weak Ed25519 device verifying key (`DPK_d`).
    pub fn device_verifying_key(&self) -> Result<Ed25519VerifyingKey, CryptoError> {
        Ed25519VerifyingKey::try_from_bytes(self.device_signing_pk)
    }
}

/// Signed monotonic per-account device roster statement (ADR-005 §3.1.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRosterStatement {
    /// Canonical transcript format version (MUST be `1`).
    pub format_version: u16,
    /// Root signing algorithm (`Ed25519` in Phase 1; reserved `Ed25519MlDsa65` for Phase 2).
    pub signature_algorithm: SigningAlgorithm,
    /// Account user identifier owning this roster.
    pub user_id: String,
    /// Monotonic root identity generation (`>= 1`; incremented only on break-glass root reset).
    pub root_generation: u64,
    /// Monotonic sequence number within `root_generation` (`>= 1`).
    pub roster_seq: u64,
    /// All-zero `[0u8; 32]` iff `roster_seq == 1`; otherwise `statement_hash` of `roster_seq - 1`.
    pub prev_hash: [u8; 32],
    /// Account root public key bytes (`32B` Ed25519 `RPK_u` in Phase 1).
    pub root_pk: Vec<u8>,
    /// UTC Unix seconds when this statement was issued.
    pub issued_at: i64,
    /// Complete device roster strictly sorted ascending by UTF-8 `device_id` bytes.
    pub entries: Vec<DeviceRosterEntry>,
    /// RFC 8032 Ed25519 signature by `RSK_u` over the canonical binary transcript.
    pub signature: Ed25519Signature,
    /// Reserved Phase 2 ML-DSA-65 signature (`None` iff `Ed25519`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<Vec<u8>>,
}

/// Unsigned input builder for [`sign_device_roster_statement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedDeviceRosterStatement {
    /// Account user identifier owning this roster.
    pub user_id: String,
    /// Monotonic root identity generation (`>= 1`).
    pub root_generation: u64,
    /// Monotonic sequence number within `root_generation` (`>= 1`).
    pub roster_seq: u64,
    /// All-zero `[0u8; 32]` iff `roster_seq == 1`; otherwise `statement_hash` of `roster_seq - 1`.
    pub prev_hash: [u8; 32],
    /// UTC Unix seconds when this statement was issued.
    pub issued_at: i64,
    /// Complete device roster strictly sorted ascending by UTF-8 `device_id` bytes.
    pub entries: Vec<DeviceRosterEntry>,
}

/// Workspace-level role committed inside a signed [`WorkspaceAuthorityStatement`] (ADR-005 §3.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum WorkspaceAuthorityRole {
    /// Read-only workspace viewer (`1`).
    Viewer = 1,
    /// Document editor (`2`).
    Editor = 2,
    /// Delegated workspace administrator (`3`; may manage `Admin`/`Editor`/`Viewer`, never `Owner`).
    Admin = 3,
    /// Workspace owner (`4`; full membership & authority control).
    Owner = 4,
}

impl WorkspaceAuthorityRole {
    /// Returns the canonical wire-format role identifier (`1..=4`).
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        self as u8
    }

    /// Returns the canonical lowercase ASCII role name (`"viewer"`, `"editor"`, `"admin"`, `"owner"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }

    /// Parses a [`WorkspaceAuthorityRole`] from its canonical wire identifier (`1..=4`).
    pub fn from_wire_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::Viewer),
            2 => Ok(Self::Editor),
            3 => Ok(Self::Admin),
            4 => Ok(Self::Owner),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported workspace authority role wire id {other}"
            ))),
        }
    }

    /// Parses a [`WorkspaceAuthorityRole`] from its canonical lowercase ASCII name.
    pub fn from_str_name(name: &str) -> Result<Self, CryptoError> {
        match name {
            "viewer" => Ok(Self::Viewer),
            "editor" => Ok(Self::Editor),
            "admin" => Ok(Self::Admin),
            "owner" => Ok(Self::Owner),
            other => Err(CryptoError::UnsupportedFormat(format!(
                "unsupported workspace authority role `{other}`"
            ))),
        }
    }

    /// Returns `true` iff this role may sign non-Owner workspace membership transitions (`Admin` or `Owner`).
    #[must_use]
    pub const fn can_manage_non_owners(self) -> bool {
        matches!(self, Self::Admin | Self::Owner)
    }

    /// Returns `true` iff this role may sign transitions that add, modify, or remove any `Owner`.
    #[must_use]
    pub const fn can_manage_owners(self) -> bool {
        matches!(self, Self::Owner)
    }
}

impl fmt::Display for WorkspaceAuthorityRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Active workspace member entry committed inside a [`WorkspaceAuthorityStatement`] (ADR-005 §3.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceAuthorityMember {
    /// Member account user identifier (non-empty UTF-8).
    pub user_id: String,
    /// Workspace-level role (`Viewer`, `Editor`, `Admin`, or `Owner`).
    pub role: WorkspaceAuthorityRole,
    /// Collaborator's pinned account root public key bytes (`32B` Ed25519 `RPK_u` in Phase 1).
    pub member_root_pk: Vec<u8>,
}

impl WorkspaceAuthorityMember {
    /// Validates and returns this member's canonical non-weak Ed25519 root verifying key (`RPK_u`).
    pub fn verifying_key(&self) -> Result<Ed25519VerifyingKey, CryptoError> {
        Ed25519VerifyingKey::try_from_slice(&self.member_root_pk)
    }
}

/// Signed monotonic workspace membership and root-key pinning statement (ADR-005 §3.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceAuthorityStatement {
    /// Canonical transcript format version (MUST be `1`).
    pub format_version: u16,
    /// Signing algorithm (`Ed25519` in Phase 1; reserved `Ed25519MlDsa65` for Phase 2).
    pub signature_algorithm: SigningAlgorithm,
    /// Opaque workspace identifier (non-empty UTF-8).
    pub workspace_id: String,
    /// Monotonic authority sequence number (`>= 1`).
    pub authority_seq: u64,
    /// Immutable genesis `wk_version` (`>= 1`) set once at `authority_seq == 1`.
    pub genesis_wk_version: u32,
    /// All-zero `[0u8; 32]` iff `authority_seq == 1`; otherwise `authority_statement_hash` of `authority_seq - 1`.
    pub prev_hash: [u8; 32],
    /// User identifier of the `Owner` or `Admin` who signed this statement.
    pub signer_user_id: String,
    /// Signer's account root public key bytes (`32B` Ed25519 `RPK_signer` in Phase 1).
    pub signer_root_pk: Vec<u8>,
    /// UTC Unix seconds when this statement was issued.
    pub issued_at: i64,
    /// Active workspace-level members strictly sorted ascending by UTF-8 `user_id` bytes.
    pub members: Vec<WorkspaceAuthorityMember>,
    /// RFC 8032 Ed25519 signature by `RSK_signer` over the canonical binary transcript.
    pub signature: Ed25519Signature,
    /// Reserved Phase 2 ML-DSA-65 signature (`None` iff `Ed25519`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<Vec<u8>>,
}

/// Unsigned input builder for [`sign_workspace_authority_statement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedWorkspaceAuthorityStatement {
    /// Opaque workspace identifier (non-empty UTF-8).
    pub workspace_id: String,
    /// Monotonic authority sequence number (`>= 1`).
    pub authority_seq: u64,
    /// Immutable genesis `wk_version` (`>= 1`).
    pub genesis_wk_version: u32,
    /// All-zero `[0u8; 32]` iff `authority_seq == 1`; otherwise `authority_statement_hash` of `authority_seq - 1`.
    pub prev_hash: [u8; 32],
    /// User identifier of the `Owner` or `Admin` signing this statement.
    pub signer_user_id: String,
    /// UTC Unix seconds when this statement was issued.
    pub issued_at: i64,
    /// Active workspace-level members strictly sorted ascending by UTF-8 `user_id` bytes.
    pub members: Vec<WorkspaceAuthorityMember>,
}

// ---------------------------------------------------------------------------
// Safe big-endian binary cursor helpers
// ---------------------------------------------------------------------------

pub(crate) struct BinaryCursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> BinaryCursor<'a> {
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    pub(crate) fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CryptoError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(CryptoError::TruncatedStream)?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or(CryptoError::TruncatedStream)?;
        self.offset = end;
        Ok(slice)
    }

    pub(crate) fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let slice = self.read_exact(N)?;
        slice.try_into().map_err(|_| CryptoError::TruncatedStream)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, CryptoError> {
        Ok(self.read_array::<1>()?[0])
    }

    pub(crate) fn read_u16_be(&mut self) -> Result<u16, CryptoError> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    pub(crate) fn read_u32_be(&mut self) -> Result<u32, CryptoError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    pub(crate) fn read_u64_be(&mut self) -> Result<u64, CryptoError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    pub(crate) fn read_i64_be(&mut self) -> Result<i64, CryptoError> {
        Ok(i64::from_be_bytes(self.read_array::<8>()?))
    }

    pub(crate) fn read_len_prefixed_bytes(&mut self) -> Result<&'a [u8], CryptoError> {
        let len_u64 = self.read_u64_be()?;
        let len = usize::try_from(len_u64).map_err(|_| CryptoError::TruncatedStream)?;
        self.read_exact(len)
    }

    pub(crate) fn read_len_prefixed_utf8(&mut self, field: &str) -> Result<String, CryptoError> {
        let raw = self.read_len_prefixed_bytes()?;
        let text = core::str::from_utf8(raw).map_err(|_| {
            CryptoError::MalformedStream(format!("field `{field}` is not valid UTF-8"))
        })?;
        Ok(text.to_owned())
    }

    pub(crate) fn ensure_eof(&self) -> Result<(), CryptoError> {
        if self.remaining() != 0 {
            return Err(CryptoError::MalformedStream(format!(
                "canonical transcript has {} trailing byte(s)",
                self.remaining()
            )));
        }
        Ok(())
    }
}

fn check_pq_signature_slot(
    sig_alg: SigningAlgorithm,
    pq_signature: Option<&[u8]>,
) -> Result<(), CryptoError> {
    sig_alg.ensure_phase1_supported()?;
    if pq_signature.is_some() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "pq_signature must be None when signature_algorithm is ed25519".to_owned(),
        ));
    }
    Ok(())
}

fn validate_prev_hash_for_seq(
    seq: u64,
    prev_hash: &[u8; 32],
    kind: &str,
) -> Result<(), CryptoError> {
    let is_zero = bool::from(prev_hash.ct_eq(&[0u8; 32]));
    if seq == 1 && !is_zero {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "{kind} genesis statement (seq == 1) must have all-zero prev_hash"
        )));
    }
    if seq > 1 && is_zero {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "{kind} statement with seq > 1 must not have all-zero prev_hash"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// F1: DeviceRosterStatement (ADR-005 §3.1.3)
// ---------------------------------------------------------------------------

fn validate_roster_entry(entry: &DeviceRosterEntry) -> Result<(), CryptoError> {
    if entry.device_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster entry device_id must not be empty".to_owned(),
        ));
    }
    validate_x25519_public_key_contributory(&entry.public_key_x25519)?;
    validate_kem_mlkem_key(entry.kem_algorithm, &entry.public_key_mlkem)?;
    let _ = Ed25519VerifyingKey::try_from_bytes(entry.device_signing_pk)?;
    match (entry.status, entry.revoked_at) {
        (RosterDeviceStatus::Active, None) | (RosterDeviceStatus::Revoked, Some(_)) => Ok(()),
        (RosterDeviceStatus::Active, Some(_)) => {
            Err(CryptoError::EnvelopeValidationFailed(format!(
                "active device `{}` must not carry revoked_at timestamp",
                entry.device_id
            )))
        }
        (RosterDeviceStatus::Revoked, None) => Err(CryptoError::EnvelopeValidationFailed(format!(
            "revoked device `{}` must carry revoked_at timestamp",
            entry.device_id
        ))),
    }
}

/// Validates and encodes a [`DeviceRosterStatement`] into its canonical ADR-005 §3.1.3
/// big-endian binary signing transcript.
pub fn encode_device_roster_transcript(
    statement: &DeviceRosterStatement,
) -> Result<Vec<u8>, CryptoError> {
    if statement.format_version != DEVICE_ROSTER_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported device roster format_version {} (expected {DEVICE_ROSTER_FORMAT_VERSION})",
            statement.format_version
        )));
    }
    statement.signature_algorithm.ensure_phase1_supported()?;
    if statement.user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster user_id must not be empty".to_owned(),
        ));
    }
    if statement.root_generation == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster root_generation must be >= 1".to_owned(),
        ));
    }
    if statement.roster_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster roster_seq must be >= 1".to_owned(),
        ));
    }
    validate_prev_hash_for_seq(statement.roster_seq, &statement.prev_hash, "device roster")?;
    let _ = Ed25519VerifyingKey::try_from_slice(&statement.root_pk)?;
    let entry_count = u32::try_from(statement.entries.len()).map_err(|_| {
        CryptoError::EnvelopeValidationFailed(
            "device roster entry count exceeds u32::MAX".to_owned(),
        )
    })?;

    let mut prev_device_id: Option<&[u8]> = None;
    for entry in &statement.entries {
        validate_roster_entry(entry)?;
        if let Some(prev) = prev_device_id
            && entry.device_id.as_bytes() <= prev
        {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "device roster entries must be strictly sorted ascending by UTF-8 device_id bytes with no duplicates (offending device_id `{}`)",
                entry.device_id
            )));
        }
        prev_device_id = Some(entry.device_id.as_bytes());
    }

    let mut out = Vec::with_capacity(160 + statement.entries.len().saturating_mul(128));
    out.extend_from_slice(DEVICE_ROSTER_STATEMENT_DOMAIN);
    out.extend_from_slice(&statement.format_version.to_be_bytes());
    out.push(statement.signature_algorithm.wire_id());
    append_len_prefixed(&mut out, statement.user_id.as_bytes());
    out.extend_from_slice(&statement.root_generation.to_be_bytes());
    out.extend_from_slice(&statement.roster_seq.to_be_bytes());
    out.extend_from_slice(&statement.prev_hash);
    append_len_prefixed(&mut out, &statement.root_pk);
    out.extend_from_slice(&statement.issued_at.to_be_bytes());
    out.extend_from_slice(&entry_count.to_be_bytes());

    for entry in &statement.entries {
        append_len_prefixed(&mut out, entry.device_id.as_bytes());
        out.push(entry.status.wire_id());
        out.push(entry.kem_algorithm.wire_id());
        out.extend_from_slice(&entry.public_key_x25519);
        append_len_prefixed(&mut out, &entry.public_key_mlkem);
        out.extend_from_slice(&entry.device_signing_pk);
        out.extend_from_slice(&entry.enrolled_at.to_be_bytes());
        match entry.revoked_at {
            None => out.push(0u8),
            Some(ts) => {
                out.push(1u8);
                out.extend_from_slice(&ts.to_be_bytes());
            }
        }
    }

    Ok(out)
}

fn decode_device_roster_entry(
    cursor: &mut BinaryCursor<'_>,
) -> Result<DeviceRosterEntry, CryptoError> {
    let device_id = cursor.read_len_prefixed_utf8("device_id")?;
    let status = RosterDeviceStatus::from_wire_id(cursor.read_u8()?)?;
    let kem_algorithm = RosterKemAlgorithm::from_wire_id(cursor.read_u8()?)?;
    let public_key_x25519 = cursor.read_array::<X25519_PUBLIC_KEY_LEN>()?;
    let public_key_mlkem_slice = cursor.read_len_prefixed_bytes()?;
    validate_kem_mlkem_key(kem_algorithm, public_key_mlkem_slice)?;
    let public_key_mlkem = public_key_mlkem_slice.to_vec();
    let device_signing_pk = cursor.read_array::<ED25519_PUBLIC_KEY_LEN>()?;
    let enrolled_at = cursor.read_i64_be()?;
    let revoked_at = match cursor.read_u8()? {
        0 => None,
        1 => Some(cursor.read_i64_be()?),
        other => {
            return Err(CryptoError::MalformedStream(format!(
                "invalid revoked_at option tag {other} (expected 0 or 1)"
            )));
        }
    };

    let entry = DeviceRosterEntry {
        device_id,
        status,
        kem_algorithm,
        public_key_x25519,
        public_key_mlkem,
        device_signing_pk,
        enrolled_at,
        revoked_at,
    };
    validate_roster_entry(&entry)?;
    Ok(entry)
}

/// Decodes a canonical ADR-005 §3.1.3 binary transcript back into a [`DeviceRosterStatement`],
/// enforcing bounded allocation, exact EOF, key validity, and canonical ordering fail-closed.
pub fn decode_device_roster_transcript(
    canonical_payload: &[u8],
    signature: Ed25519Signature,
    pq_signature: Option<Vec<u8>>,
) -> Result<DeviceRosterStatement, CryptoError> {
    let mut cursor = BinaryCursor::new(canonical_payload);
    let domain = cursor.read_exact(DEVICE_ROSTER_STATEMENT_DOMAIN.len())?;
    if domain != DEVICE_ROSTER_STATEMENT_DOMAIN {
        return Err(CryptoError::MalformedStream(
            "device roster transcript domain separator mismatch".to_owned(),
        ));
    }

    let format_version = cursor.read_u16_be()?;
    if format_version != DEVICE_ROSTER_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported device roster format_version {format_version} (expected {DEVICE_ROSTER_FORMAT_VERSION})"
        )));
    }

    let signature_algorithm = SigningAlgorithm::from_wire_id(cursor.read_u8()?)?;
    check_pq_signature_slot(signature_algorithm, pq_signature.as_deref())?;

    let user_id = cursor.read_len_prefixed_utf8("user_id")?;
    if user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster user_id must not be empty".to_owned(),
        ));
    }

    let root_generation = cursor.read_u64_be()?;
    if root_generation == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster root_generation must be >= 1".to_owned(),
        ));
    }

    let roster_seq = cursor.read_u64_be()?;
    if roster_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster roster_seq must be >= 1".to_owned(),
        ));
    }

    let prev_hash = cursor.read_array::<32>()?;
    validate_prev_hash_for_seq(roster_seq, &prev_hash, "device roster")?;

    let root_pk_slice = cursor.read_len_prefixed_bytes()?;
    let _ = Ed25519VerifyingKey::try_from_slice(root_pk_slice)?;
    let root_pk = root_pk_slice.to_vec();

    let issued_at = cursor.read_i64_be()?;
    let entry_count = cursor.read_u32_be()?;

    let min_required = u64::from(entry_count)
        .checked_mul(MIN_ROSTER_ENTRY_ENCODED_LEN)
        .ok_or(CryptoError::TruncatedStream)?;
    let remaining_u64 = u64::try_from(cursor.remaining()).map_err(|_| {
        CryptoError::MalformedStream("device roster payload length overflow".to_owned())
    })?;
    if min_required > remaining_u64 {
        return Err(CryptoError::TruncatedStream);
    }

    let entry_count_usize = usize::try_from(entry_count).map_err(|_| {
        CryptoError::MalformedStream("device roster entry count exceeds usize".to_owned())
    })?;
    let mut entries = Vec::with_capacity(entry_count_usize);
    let mut prev_device_id: Option<String> = None;

    for _ in 0..entry_count_usize {
        let entry = decode_device_roster_entry(&mut cursor)?;
        if let Some(prev) = &prev_device_id
            && entry.device_id.as_bytes() <= prev.as_bytes()
        {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "device roster entries must be strictly sorted ascending by UTF-8 device_id bytes with no duplicates (offending device_id `{}`)",
                entry.device_id
            )));
        }
        prev_device_id = Some(entry.device_id.clone());
        entries.push(entry);
    }

    cursor.ensure_eof()?;

    Ok(DeviceRosterStatement {
        format_version,
        signature_algorithm,
        user_id,
        root_generation,
        roster_seq,
        prev_hash,
        root_pk,
        issued_at,
        entries,
        signature,
        pq_signature,
    })
}

/// Computes `SHA-256(b"veil-v1-device-roster-hash\0" || canonical_transcript)`.
#[must_use]
pub fn hash_device_roster_transcript_bytes(canonical_transcript: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DEVICE_ROSTER_HASH_DOMAIN);
    hasher.update(canonical_transcript);
    hasher.finalize().into()
}

/// Encodes `statement` and computes its canonical `statement_hash`.
pub fn hash_device_roster_statement(
    statement: &DeviceRosterStatement,
) -> Result<[u8; 32], CryptoError> {
    let transcript = encode_device_roster_transcript(statement)?;
    Ok(hash_device_roster_transcript_bytes(&transcript))
}

/// Validates and signs an [`UnsignedDeviceRosterStatement`] using `RSK_u` (`signing_key`).
pub fn sign_device_roster_statement(
    unsigned: UnsignedDeviceRosterStatement,
    signing_key: &Ed25519SigningKey,
) -> Result<DeviceRosterStatement, CryptoError> {
    let root_pk = signing_key.verifying_key()?.as_bytes().to_vec();
    let mut statement = DeviceRosterStatement {
        format_version: DEVICE_ROSTER_FORMAT_VERSION,
        signature_algorithm: SigningAlgorithm::Ed25519,
        user_id: unsigned.user_id,
        root_generation: unsigned.root_generation,
        roster_seq: unsigned.roster_seq,
        prev_hash: unsigned.prev_hash,
        root_pk,
        issued_at: unsigned.issued_at,
        entries: unsigned.entries,
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    };
    let transcript = encode_device_roster_transcript(&statement)?;
    statement.signature = signing_key.sign(&transcript)?;
    Ok(statement)
}

/// Strictly verifies a single [`DeviceRosterStatement`] and returns its canonical `statement_hash`.
pub fn verify_device_roster_statement(
    statement: &DeviceRosterStatement,
) -> Result<[u8; 32], CryptoError> {
    check_pq_signature_slot(
        statement.signature_algorithm,
        statement.pq_signature.as_deref(),
    )?;
    let transcript = encode_device_roster_transcript(statement)?;
    let root_vk = Ed25519VerifyingKey::try_from_slice(&statement.root_pk)?;
    root_vk.verify_strict(&transcript, &statement.signature)?;
    Ok(hash_device_roster_transcript_bytes(&transcript))
}

fn verify_existing_device_entry_transition(
    p: &DeviceRosterEntry,
    n: &DeviceRosterEntry,
) -> Result<(), CryptoError> {
    if p.kem_algorithm == RosterKemAlgorithm::X25519MlKem768
        && n.kem_algorithm == RosterKemAlgorithm::X25519
    {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "device `{}` attempted forbidden PQ KEM downgrade from x25519-mlkem768 to x25519",
            p.device_id
        )));
    }
    if n.kem_algorithm != p.kem_algorithm {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "device `{}` kem_algorithm is immutable once enrolled",
            p.device_id
        )));
    }
    if !bool::from(n.public_key_x25519.ct_eq(&p.public_key_x25519)) {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "device `{}` public_key_x25519 is immutable once enrolled",
            p.device_id
        )));
    }
    if !bool::from(
        n.public_key_mlkem
            .as_slice()
            .ct_eq(p.public_key_mlkem.as_slice()),
    ) {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "device `{}` public_key_mlkem is immutable once enrolled",
            p.device_id
        )));
    }
    if !bool::from(n.device_signing_pk.ct_eq(&p.device_signing_pk)) {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "device `{}` device_signing_pk is immutable once enrolled",
            p.device_id
        )));
    }
    if n.enrolled_at != p.enrolled_at {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "device `{}` enrolled_at is immutable once enrolled",
            p.device_id
        )));
    }
    if p.status == RosterDeviceStatus::Revoked {
        if n.status != RosterDeviceStatus::Revoked {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "revoked device `{}` tombstone cannot be resurrected to Active",
                p.device_id
            )));
        }
        if n.revoked_at != p.revoked_at {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "revoked device `{}` tombstone revoked_at timestamp is immutable",
                p.device_id
            )));
        }
    }
    Ok(())
}

fn verify_device_roster_step(
    prev: &DeviceRosterStatement,
    prev_hash: [u8; 32],
    next: &DeviceRosterStatement,
) -> Result<[u8; 32], CryptoError> {
    if next.user_id != prev.user_id {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "device roster user_id mismatch: expected `{}`, got `{}`",
            prev.user_id, next.user_id
        )));
    }
    if next.root_generation != prev.root_generation {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "device roster root_generation mismatch: expected {}, got {}",
            prev.root_generation, next.root_generation
        )));
    }
    let expected_seq = prev
        .roster_seq
        .checked_add(1)
        .ok_or(CryptoError::SequenceOverflow)?;
    if next.roster_seq != expected_seq {
        return Err(CryptoError::SequenceMismatch {
            expected: expected_seq,
            actual: next.roster_seq,
        });
    }
    if !bool::from(next.prev_hash.ct_eq(&prev_hash)) {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster prev_hash does not match previous statement_hash".to_owned(),
        ));
    }
    if next.signature_algorithm != prev.signature_algorithm {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster signature_algorithm cannot change within a root_generation".to_owned(),
        ));
    }
    if !bool::from(next.root_pk.as_slice().ct_eq(prev.root_pk.as_slice())) {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster root_pk cannot change within the same root_generation".to_owned(),
        ));
    }

    let next_hash = verify_device_roster_statement(next)?;

    let mut prev_idx = 0usize;
    let mut next_idx = 0usize;
    while prev_idx < prev.entries.len() {
        let p = &prev.entries[prev_idx];
        let Some(n) = next.entries.get(next_idx) else {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "device roster is append-only: previously present device `{}` was omitted",
                p.device_id
            )));
        };
        match n.device_id.as_bytes().cmp(p.device_id.as_bytes()) {
            Ordering::Less => {
                next_idx += 1;
            }
            Ordering::Greater => {
                return Err(CryptoError::EnvelopeValidationFailed(format!(
                    "device roster is append-only: previously present device `{}` was omitted",
                    p.device_id
                )));
            }
            Ordering::Equal => {
                verify_existing_device_entry_transition(p, n)?;
                prev_idx += 1;
                next_idx += 1;
            }
        }
    }

    Ok(next_hash)
}

/// Verifies a genesis (`prev == None`) or consecutive (`prev == Some(p)`) [`DeviceRosterStatement`]
/// transition and returns `next`'s verified `statement_hash`.
pub fn verify_device_roster_transition(
    prev: Option<&DeviceRosterStatement>,
    next: &DeviceRosterStatement,
) -> Result<[u8; 32], CryptoError> {
    match prev {
        None => {
            if next.roster_seq != 1 {
                return Err(CryptoError::SequenceMismatch {
                    expected: 1,
                    actual: next.roster_seq,
                });
            }
            verify_device_roster_statement(next)
        }
        Some(prev_stmt) => {
            let prev_hash = verify_device_roster_statement(prev_stmt)?;
            verify_device_roster_step(prev_stmt, prev_hash, next)
        }
    }
}

/// Verifies an entire ordered [`DeviceRosterStatement`] chain starting from genesis (`roster_seq == 1`)
/// and returns the head `statement_hash`.
pub fn verify_device_roster_chain(
    statements: &[DeviceRosterStatement],
) -> Result<[u8; 32], CryptoError> {
    let Some(first) = statements.first() else {
        return Err(CryptoError::EnvelopeValidationFailed(
            "device roster chain must contain at least one statement".to_owned(),
        ));
    };
    let mut head_hash = verify_device_roster_transition(None, first)?;
    for pair in statements.windows(2) {
        head_hash = verify_device_roster_step(&pair[0], head_hash, &pair[1])?;
    }
    Ok(head_hash)
}

// ---------------------------------------------------------------------------
// F2: WorkspaceAuthorityStatement (ADR-005 §3.2.1)
// ---------------------------------------------------------------------------

/// Validates structural/key/ordering invariants and encodes a [`WorkspaceAuthorityStatement`]
/// into its canonical ADR-005 §3.2.1 big-endian binary signing transcript.
pub fn encode_workspace_authority_transcript(
    statement: &WorkspaceAuthorityStatement,
) -> Result<Vec<u8>, CryptoError> {
    if statement.format_version != WORKSPACE_AUTHORITY_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported workspace authority format_version {} (expected {WORKSPACE_AUTHORITY_FORMAT_VERSION})",
            statement.format_version
        )));
    }
    statement.signature_algorithm.ensure_phase1_supported()?;
    if statement.workspace_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority workspace_id must not be empty".to_owned(),
        ));
    }
    if statement.authority_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority authority_seq must be >= 1".to_owned(),
        ));
    }
    if statement.genesis_wk_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority genesis_wk_version must be >= 1".to_owned(),
        ));
    }
    validate_prev_hash_for_seq(
        statement.authority_seq,
        &statement.prev_hash,
        "workspace authority",
    )?;
    if statement.signer_user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority signer_user_id must not be empty".to_owned(),
        ));
    }
    let _ = Ed25519VerifyingKey::try_from_slice(&statement.signer_root_pk)?;
    let member_count = u32::try_from(statement.members.len()).map_err(|_| {
        CryptoError::EnvelopeValidationFailed(
            "workspace authority member count exceeds u32::MAX".to_owned(),
        )
    })?;

    let mut prev_user_id: Option<&[u8]> = None;
    for member in &statement.members {
        if member.user_id.is_empty() {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace authority member user_id must not be empty".to_owned(),
            ));
        }
        let _ = member.verifying_key()?;
        if let Some(prev) = prev_user_id
            && member.user_id.as_bytes() <= prev
        {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "workspace authority members must be strictly sorted ascending by UTF-8 user_id bytes with no duplicates (offending user_id `{}`)",
                member.user_id
            )));
        }
        prev_user_id = Some(member.user_id.as_bytes());
    }

    let mut out = Vec::with_capacity(192 + statement.members.len().saturating_mul(64));
    out.extend_from_slice(WORKSPACE_AUTHORITY_STATEMENT_DOMAIN);
    out.extend_from_slice(&statement.format_version.to_be_bytes());
    out.push(statement.signature_algorithm.wire_id());
    append_len_prefixed(&mut out, statement.workspace_id.as_bytes());
    out.extend_from_slice(&statement.authority_seq.to_be_bytes());
    out.extend_from_slice(&statement.genesis_wk_version.to_be_bytes());
    out.extend_from_slice(&statement.prev_hash);
    append_len_prefixed(&mut out, statement.signer_user_id.as_bytes());
    append_len_prefixed(&mut out, &statement.signer_root_pk);
    out.extend_from_slice(&statement.issued_at.to_be_bytes());
    out.extend_from_slice(&member_count.to_be_bytes());

    for member in &statement.members {
        append_len_prefixed(&mut out, member.user_id.as_bytes());
        out.push(member.role.wire_id());
        append_len_prefixed(&mut out, &member.member_root_pk);
    }

    Ok(out)
}

/// Decodes a canonical ADR-005 §3.2.1 binary transcript back into a [`WorkspaceAuthorityStatement`],
/// enforcing bounded allocation, exact EOF, key validity, and canonical ordering fail-closed.
#[allow(clippy::too_many_lines)]
pub fn decode_workspace_authority_transcript(
    canonical_payload: &[u8],
    signature: Ed25519Signature,
    pq_signature: Option<Vec<u8>>,
) -> Result<WorkspaceAuthorityStatement, CryptoError> {
    let mut cursor = BinaryCursor::new(canonical_payload);
    let domain = cursor.read_exact(WORKSPACE_AUTHORITY_STATEMENT_DOMAIN.len())?;
    if domain != WORKSPACE_AUTHORITY_STATEMENT_DOMAIN {
        return Err(CryptoError::MalformedStream(
            "workspace authority transcript domain separator mismatch".to_owned(),
        ));
    }

    let format_version = cursor.read_u16_be()?;
    if format_version != WORKSPACE_AUTHORITY_FORMAT_VERSION {
        return Err(CryptoError::UnsupportedFormat(format!(
            "unsupported workspace authority format_version {format_version} (expected {WORKSPACE_AUTHORITY_FORMAT_VERSION})"
        )));
    }

    let sig_alg_id = cursor.read_u8()?;
    let signature_algorithm = SigningAlgorithm::from_wire_id(sig_alg_id)?;
    check_pq_signature_slot(signature_algorithm, pq_signature.as_deref())?;

    let workspace_id = cursor.read_len_prefixed_utf8("workspace_id")?;
    if workspace_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority workspace_id must not be empty".to_owned(),
        ));
    }

    let authority_seq = cursor.read_u64_be()?;
    if authority_seq == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority authority_seq must be >= 1".to_owned(),
        ));
    }

    let genesis_wk_version = cursor.read_u32_be()?;
    if genesis_wk_version == 0 {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority genesis_wk_version must be >= 1".to_owned(),
        ));
    }

    let prev_hash = cursor.read_array::<32>()?;
    validate_prev_hash_for_seq(authority_seq, &prev_hash, "workspace authority")?;

    let signer_user_id = cursor.read_len_prefixed_utf8("signer_user_id")?;
    if signer_user_id.is_empty() {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority signer_user_id must not be empty".to_owned(),
        ));
    }

    let signer_root_pk_slice = cursor.read_len_prefixed_bytes()?;
    let _ = Ed25519VerifyingKey::try_from_slice(signer_root_pk_slice)?;
    let signer_root_pk = signer_root_pk_slice.to_vec();

    let issued_at = cursor.read_i64_be()?;
    let member_count = cursor.read_u32_be()?;

    let min_required = u64::from(member_count)
        .checked_mul(MIN_AUTHORITY_MEMBER_ENCODED_LEN)
        .ok_or(CryptoError::TruncatedStream)?;
    let remaining_u64 = u64::try_from(cursor.remaining()).map_err(|_| {
        CryptoError::MalformedStream("workspace authority payload length overflow".to_owned())
    })?;
    if min_required > remaining_u64 {
        return Err(CryptoError::TruncatedStream);
    }

    let member_count_usize = usize::try_from(member_count).map_err(|_| {
        CryptoError::MalformedStream("workspace authority member count exceeds usize".to_owned())
    })?;
    let mut members = Vec::with_capacity(member_count_usize);
    let mut prev_user_id: Option<String> = None;

    for _ in 0..member_count_usize {
        let user_id = cursor.read_len_prefixed_utf8("member.user_id")?;
        if user_id.is_empty() {
            return Err(CryptoError::EnvelopeValidationFailed(
                "workspace authority member user_id must not be empty".to_owned(),
            ));
        }
        let role = WorkspaceAuthorityRole::from_wire_id(cursor.read_u8()?)?;
        let member_root_pk_slice = cursor.read_len_prefixed_bytes()?;
        let _ = Ed25519VerifyingKey::try_from_slice(member_root_pk_slice)?;
        let member_root_pk = member_root_pk_slice.to_vec();

        if let Some(prev) = &prev_user_id
            && user_id.as_bytes() <= prev.as_bytes()
        {
            return Err(CryptoError::EnvelopeValidationFailed(format!(
                "workspace authority members must be strictly sorted ascending by UTF-8 user_id bytes with no duplicates (offending user_id `{user_id}`)"
            )));
        }
        prev_user_id = Some(user_id.clone());
        members.push(WorkspaceAuthorityMember {
            user_id,
            role,
            member_root_pk,
        });
    }

    cursor.ensure_eof()?;

    Ok(WorkspaceAuthorityStatement {
        format_version,
        signature_algorithm,
        workspace_id,
        authority_seq,
        genesis_wk_version,
        prev_hash,
        signer_user_id,
        signer_root_pk,
        issued_at,
        members,
        signature,
        pq_signature,
    })
}

/// Computes `SHA-256(b"veil-v1-workspace-authority-hash\0" || canonical_transcript)`.
#[must_use]
pub fn hash_workspace_authority_transcript_bytes(canonical_transcript: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(WORKSPACE_AUTHORITY_HASH_DOMAIN);
    hasher.update(canonical_transcript);
    hasher.finalize().into()
}

/// Encodes `statement` and computes its canonical `authority_statement_hash`.
pub fn hash_workspace_authority_statement(
    statement: &WorkspaceAuthorityStatement,
) -> Result<[u8; 32], CryptoError> {
    let transcript = encode_workspace_authority_transcript(statement)?;
    Ok(hash_workspace_authority_transcript_bytes(&transcript))
}

fn find_member_sorted<'a>(
    members: &'a [WorkspaceAuthorityMember],
    user_id: &str,
) -> Option<&'a WorkspaceAuthorityMember> {
    members
        .binary_search_by(|m| m.user_id.as_bytes().cmp(user_id.as_bytes()))
        .ok()
        .and_then(|idx| members.get(idx))
}

fn verify_genesis_authority_signer(
    statement: &WorkspaceAuthorityStatement,
) -> Result<(), CryptoError> {
    let Some(signer_member) = find_member_sorted(&statement.members, &statement.signer_user_id)
    else {
        return Err(CryptoError::AuthorityPermissionDenied(format!(
            "genesis authority signer `{}` is not listed in members",
            statement.signer_user_id
        )));
    };
    if signer_member.role != WorkspaceAuthorityRole::Owner {
        return Err(CryptoError::AuthorityPermissionDenied(format!(
            "genesis authority signer `{}` must have role Owner, got {}",
            statement.signer_user_id, signer_member.role
        )));
    }
    if !bool::from(
        signer_member
            .member_root_pk
            .as_slice()
            .ct_eq(statement.signer_root_pk.as_slice()),
    ) {
        return Err(CryptoError::EnvelopeValidationFailed(
            "genesis signer_root_pk does not match members[signer_user_id].member_root_pk"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validates and signs an [`UnsignedWorkspaceAuthorityStatement`] using `RSK_signer` (`signing_key`).
pub fn sign_workspace_authority_statement(
    unsigned: UnsignedWorkspaceAuthorityStatement,
    signing_key: &Ed25519SigningKey,
) -> Result<WorkspaceAuthorityStatement, CryptoError> {
    if !unsigned
        .members
        .iter()
        .any(|m| m.role == WorkspaceAuthorityRole::Owner)
    {
        return Err(CryptoError::LastWorkspaceOwner);
    }

    let signer_root_pk = signing_key.verifying_key()?.as_bytes().to_vec();
    let mut statement = WorkspaceAuthorityStatement {
        format_version: WORKSPACE_AUTHORITY_FORMAT_VERSION,
        signature_algorithm: SigningAlgorithm::Ed25519,
        workspace_id: unsigned.workspace_id,
        authority_seq: unsigned.authority_seq,
        genesis_wk_version: unsigned.genesis_wk_version,
        prev_hash: unsigned.prev_hash,
        signer_user_id: unsigned.signer_user_id,
        signer_root_pk,
        issued_at: unsigned.issued_at,
        members: unsigned.members,
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    };
    let transcript = encode_workspace_authority_transcript(&statement)?;
    if statement.authority_seq == 1 {
        verify_genesis_authority_signer(&statement)?;
    }
    statement.signature = signing_key.sign(&transcript)?;
    Ok(statement)
}

/// Strictly verifies a single [`WorkspaceAuthorityStatement`] and returns its canonical
/// `authority_statement_hash`.
///
/// Enforces `>= 1` active `Owner` (`LastWorkspaceOwner`), strict Ed25519 verification, and
/// (when `authority_seq == 1`) genesis `Owner` signer binding.
pub fn verify_workspace_authority_statement(
    statement: &WorkspaceAuthorityStatement,
) -> Result<[u8; 32], CryptoError> {
    check_pq_signature_slot(
        statement.signature_algorithm,
        statement.pq_signature.as_deref(),
    )?;
    let transcript = encode_workspace_authority_transcript(statement)?;
    let signer_vk = Ed25519VerifyingKey::try_from_slice(&statement.signer_root_pk)?;
    signer_vk.verify_strict(&transcript, &statement.signature)?;

    if !statement
        .members
        .iter()
        .any(|m| m.role == WorkspaceAuthorityRole::Owner)
    {
        return Err(CryptoError::LastWorkspaceOwner);
    }

    if statement.authority_seq == 1 {
        verify_genesis_authority_signer(statement)?;
    }

    Ok(hash_workspace_authority_transcript_bytes(&transcript))
}

/// Returns `true` iff the exact ordered set of `Owner` `(user_id, member_root_pk)` tuples
/// changed between `prev_members` and `next_members` (catching any Owner addition, promotion,
/// removal, demotion, or `member_root_pk` rotation).
fn owner_entries_changed(
    prev_members: &[WorkspaceAuthorityMember],
    next_members: &[WorkspaceAuthorityMember],
) -> bool {
    let mut prev_owners = prev_members
        .iter()
        .filter(|m| m.role == WorkspaceAuthorityRole::Owner);
    let mut next_owners = next_members
        .iter()
        .filter(|m| m.role == WorkspaceAuthorityRole::Owner);

    loop {
        match (prev_owners.next(), next_owners.next()) {
            (None, None) => return false,
            (Some(p), Some(n)) => {
                if p.user_id != n.user_id
                    || !bool::from(
                        p.member_root_pk
                            .as_slice()
                            .ct_eq(n.member_root_pk.as_slice()),
                    )
                {
                    return true;
                }
            }
            _ => return true,
        }
    }
}

fn verify_workspace_authority_step(
    prev: &WorkspaceAuthorityStatement,
    prev_hash: [u8; 32],
    next: &WorkspaceAuthorityStatement,
) -> Result<[u8; 32], CryptoError> {
    if next.workspace_id != prev.workspace_id {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "workspace authority workspace_id mismatch: expected `{}`, got `{}`",
            prev.workspace_id, next.workspace_id
        )));
    }
    let expected_seq = prev
        .authority_seq
        .checked_add(1)
        .ok_or(CryptoError::SequenceOverflow)?;
    if next.authority_seq != expected_seq {
        return Err(CryptoError::SequenceMismatch {
            expected: expected_seq,
            actual: next.authority_seq,
        });
    }
    if next.genesis_wk_version != prev.genesis_wk_version {
        return Err(CryptoError::EnvelopeValidationFailed(format!(
            "workspace authority genesis_wk_version is immutable: expected {}, got {}",
            prev.genesis_wk_version, next.genesis_wk_version
        )));
    }
    if !bool::from(next.prev_hash.ct_eq(&prev_hash)) {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority prev_hash does not match previous authority_statement_hash"
                .to_owned(),
        ));
    }

    check_pq_signature_slot(next.signature_algorithm, next.pq_signature.as_deref())?;
    let next_transcript = encode_workspace_authority_transcript(next)?;
    let next_signer_vk = Ed25519VerifyingKey::try_from_slice(&next.signer_root_pk)?;
    next_signer_vk.verify_strict(&next_transcript, &next.signature)?;

    let Some(prev_signer) = find_member_sorted(&prev.members, &next.signer_user_id) else {
        return Err(CryptoError::AuthorityPermissionDenied(format!(
            "signer `{}` is not an active member in authority_seq {}",
            next.signer_user_id, prev.authority_seq
        )));
    };
    if !bool::from(
        next.signer_root_pk
            .as_slice()
            .ct_eq(prev_signer.member_root_pk.as_slice()),
    ) {
        return Err(CryptoError::EnvelopeValidationFailed(
            "signer_root_pk mismatch against previous workspace authority statement".to_owned(),
        ));
    }

    // Enforce RBAC permissions BEFORE checking LastWorkspaceOwner so an Admin attempting
    // to remove the sole Owner deterministically fails with AuthorityPermissionDenied (403).
    let touched_owners = owner_entries_changed(&prev.members, &next.members);
    if touched_owners {
        if !prev_signer.role.can_manage_owners() {
            return Err(CryptoError::AuthorityPermissionDenied(format!(
                "signer `{}` with role {} cannot add, modify, or remove workspace Owners",
                next.signer_user_id, prev_signer.role
            )));
        }
    } else if !prev_signer.role.can_manage_non_owners() {
        return Err(CryptoError::AuthorityPermissionDenied(format!(
            "signer `{}` with role {} cannot modify workspace authority membership",
            next.signer_user_id, prev_signer.role
        )));
    }

    if !next
        .members
        .iter()
        .any(|m| m.role == WorkspaceAuthorityRole::Owner)
    {
        return Err(CryptoError::LastWorkspaceOwner);
    }

    Ok(hash_workspace_authority_transcript_bytes(&next_transcript))
}

/// Verifies a genesis (`prev == None`) or consecutive (`prev == Some(p)`)
/// [`WorkspaceAuthorityStatement`] transition and returns `next`'s verified
/// `authority_statement_hash`.
pub fn verify_workspace_authority_transition(
    prev: Option<&WorkspaceAuthorityStatement>,
    next: &WorkspaceAuthorityStatement,
) -> Result<[u8; 32], CryptoError> {
    match prev {
        None => {
            if next.authority_seq != 1 {
                return Err(CryptoError::SequenceMismatch {
                    expected: 1,
                    actual: next.authority_seq,
                });
            }
            verify_workspace_authority_statement(next)
        }
        Some(prev_stmt) => {
            let prev_hash = verify_workspace_authority_statement(prev_stmt)?;
            verify_workspace_authority_step(prev_stmt, prev_hash, next)
        }
    }
}

/// Verifies an entire ordered [`WorkspaceAuthorityStatement`] chain starting from genesis
/// (`authority_seq == 1`) and returns the head `authority_statement_hash`.
pub fn verify_workspace_authority_chain(
    statements: &[WorkspaceAuthorityStatement],
) -> Result<[u8; 32], CryptoError> {
    let Some(first) = statements.first() else {
        return Err(CryptoError::EnvelopeValidationFailed(
            "workspace authority chain must contain at least one statement".to_owned(),
        ));
    };
    let mut head_hash = verify_workspace_authority_transition(None, first)?;
    for pair in statements.windows(2) {
        head_hash = verify_workspace_authority_step(&pair[0], head_hash, &pair[1])?;
    }
    Ok(head_hash)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::envelope::{HybridClientKeyPair, ML_KEM_768_PUBLIC_KEY_LEN};
    use crate::memory::MemoryLockPolicy;
    use crate::signing::{ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN};

    fn make_ed25519_key(seed_byte: u8) -> Ed25519SigningKey {
        let seed =
            crate::memory::SecretBuffer::with_policy([seed_byte; 32], MemoryLockPolicy::BestEffort)
                .unwrap();
        Ed25519SigningKey::from_secret_buffer(seed).unwrap()
    }

    fn make_hybrid_entry(
        device_id: &str,
        status: RosterDeviceStatus,
        seed_byte: u8,
        enrolled_at: i64,
        revoked_at: Option<i64>,
    ) -> DeviceRosterEntry {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dsk = make_ed25519_key(seed_byte);
        let dpk = dsk.verifying_key().unwrap();
        DeviceRosterEntry {
            device_id: device_id.to_owned(),
            status,
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *kp.public_key().x25519.as_bytes(),
            public_key_mlkem: kp.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: *dpk.as_bytes(),
            enrolled_at,
            revoked_at,
        }
    }

    fn make_classical_entry(
        device_id: &str,
        status: RosterDeviceStatus,
        seed_byte: u8,
        enrolled_at: i64,
        revoked_at: Option<i64>,
    ) -> DeviceRosterEntry {
        let dsk = make_ed25519_key(seed_byte);
        let dpk = dsk.verifying_key().unwrap();
        DeviceRosterEntry {
            device_id: device_id.to_owned(),
            status,
            kem_algorithm: RosterKemAlgorithm::X25519,
            public_key_x25519: [seed_byte.wrapping_add(1); 32],
            public_key_mlkem: Vec::new(),
            device_signing_pk: *dpk.as_bytes(),
            enrolled_at,
            revoked_at,
        }
    }

    fn make_member(
        user_id: &str,
        role: WorkspaceAuthorityRole,
        key: &Ed25519SigningKey,
    ) -> WorkspaceAuthorityMember {
        WorkspaceAuthorityMember {
            user_id: user_id.to_owned(),
            role,
            member_root_pk: key.verifying_key().unwrap().as_bytes().to_vec(),
        }
    }

    fn sign_raw_authority_statement(
        mut statement: WorkspaceAuthorityStatement,
        key: &Ed25519SigningKey,
    ) -> WorkspaceAuthorityStatement {
        let transcript = encode_workspace_authority_transcript(&statement).unwrap();
        statement.signature = key.sign(&transcript).unwrap();
        statement
    }

    #[test]
    fn domain_constants_match_adr_005_verbatim() {
        assert_eq!(
            DEVICE_ROSTER_STATEMENT_DOMAIN,
            b"veil-v1-device-roster-statement\0"
        );
        assert_eq!(DEVICE_ROSTER_STATEMENT_DOMAIN.len(), 32);
        assert_eq!(DEVICE_ROSTER_HASH_DOMAIN, b"veil-v1-device-roster-hash\0");
        assert_eq!(DEVICE_ROSTER_HASH_DOMAIN.len(), 27);
        assert_eq!(
            WORKSPACE_AUTHORITY_STATEMENT_DOMAIN,
            b"veil-v1-workspace-authority-statement\0"
        );
        assert_eq!(WORKSPACE_AUTHORITY_STATEMENT_DOMAIN.len(), 38);
        assert_eq!(
            WORKSPACE_AUTHORITY_HASH_DOMAIN,
            b"veil-v1-workspace-authority-hash\0"
        );
        assert_eq!(WORKSPACE_AUTHORITY_HASH_DOMAIN.len(), 33);
        assert_eq!(ML_DSA_65_PUBLIC_KEY_LEN, 1_952);
        assert_eq!(ML_DSA_65_SIGNATURE_LEN, 3_309);
    }

    #[test]
    fn device_roster_transcript_exact_byte_layout_golden_vector() {
        let rsk = make_ed25519_key(0x11);
        let rpk = rsk.verifying_key().unwrap();
        let active_classical = make_classical_entry(
            "dev_01_alpha",
            RosterDeviceStatus::Active,
            0x22,
            1_700_000_001,
            None,
        );
        let revoked_hybrid = make_hybrid_entry(
            "dev_02_beta",
            RosterDeviceStatus::Revoked,
            0x33,
            1_700_000_002,
            Some(1_700_000_999),
        );

        let stmt = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_alice".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_700_001_000,
                entries: vec![active_classical.clone(), revoked_hybrid.clone()],
            },
            &rsk,
        )
        .unwrap();

        let encoded = encode_device_roster_transcript(&stmt).unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(b"veil-v1-device-roster-statement\0");
        expected.extend_from_slice(&1u16.to_be_bytes());
        expected.push(1u8);
        expected.extend_from_slice(&9u64.to_be_bytes());
        expected.extend_from_slice(b"usr_alice");
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&[0u8; 32]);
        expected.extend_from_slice(&32u64.to_be_bytes());
        expected.extend_from_slice(rpk.as_bytes());
        expected.extend_from_slice(&1_700_001_000i64.to_be_bytes());
        expected.extend_from_slice(&2u32.to_be_bytes());

        // Entry 1: Active classical
        expected.extend_from_slice(&(active_classical.device_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(active_classical.device_id.as_bytes());
        expected.push(1u8);
        expected.push(1u8);
        expected.extend_from_slice(&active_classical.public_key_x25519);
        expected.extend_from_slice(&0u64.to_be_bytes());
        expected.extend_from_slice(&active_classical.device_signing_pk);
        expected.extend_from_slice(&1_700_000_001i64.to_be_bytes());
        expected.push(0u8);

        // Entry 2: Revoked hybrid
        expected.extend_from_slice(&(revoked_hybrid.device_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(revoked_hybrid.device_id.as_bytes());
        expected.push(2u8);
        expected.push(2u8);
        expected.extend_from_slice(&revoked_hybrid.public_key_x25519);
        expected.extend_from_slice(&(ML_KEM_768_PUBLIC_KEY_LEN as u64).to_be_bytes());
        expected.extend_from_slice(&revoked_hybrid.public_key_mlkem);
        expected.extend_from_slice(&revoked_hybrid.device_signing_pk);
        expected.extend_from_slice(&1_700_000_002i64.to_be_bytes());
        expected.push(1u8);
        expected.extend_from_slice(&1_700_000_999i64.to_be_bytes());

        assert_eq!(encoded, expected);

        let mut h = Sha256::new();
        h.update(b"veil-v1-device-roster-hash\0");
        h.update(&expected);
        let expected_hash: [u8; 32] = h.finalize().into();

        assert_eq!(hash_device_roster_statement(&stmt).unwrap(), expected_hash);
        assert_eq!(
            verify_device_roster_statement(&stmt).unwrap(),
            expected_hash
        );

        let decoded = decode_device_roster_transcript(&encoded, stmt.signature, None).unwrap();
        assert_eq!(decoded, stmt);
    }

    #[test]
    fn workspace_authority_transcript_exact_byte_layout_golden_vector() {
        let owner_k = make_ed25519_key(0x01);
        let admin_k = make_ed25519_key(0x02);
        let editor_k = make_ed25519_key(0x03);
        let viewer_k = make_ed25519_key(0x04);

        let members = vec![
            make_member("usr_1_owner", WorkspaceAuthorityRole::Owner, &owner_k),
            make_member("usr_2_admin", WorkspaceAuthorityRole::Admin, &admin_k),
            make_member("usr_3_editor", WorkspaceAuthorityRole::Editor, &editor_k),
            make_member("usr_4_viewer", WorkspaceAuthorityRole::Viewer, &viewer_k),
        ];

        let stmt = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_golden_01".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 5,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_1_owner".to_owned(),
                issued_at: 1_700_002_000,
                members: members.clone(),
            },
            &owner_k,
        )
        .unwrap();

        let encoded = encode_workspace_authority_transcript(&stmt).unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(b"veil-v1-workspace-authority-statement\0");
        expected.extend_from_slice(&1u16.to_be_bytes());
        expected.push(1u8);
        expected.extend_from_slice(&12u64.to_be_bytes());
        expected.extend_from_slice(b"ws_golden_01");
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&5u32.to_be_bytes());
        expected.extend_from_slice(&[0u8; 32]);
        expected.extend_from_slice(&11u64.to_be_bytes());
        expected.extend_from_slice(b"usr_1_owner");
        expected.extend_from_slice(&32u64.to_be_bytes());
        expected.extend_from_slice(owner_k.verifying_key().unwrap().as_bytes());
        expected.extend_from_slice(&1_700_002_000i64.to_be_bytes());
        expected.extend_from_slice(&4u32.to_be_bytes());
        for (member, wire_role) in members.iter().zip([4u8, 3u8, 2u8, 1u8]) {
            expected.extend_from_slice(&(member.user_id.len() as u64).to_be_bytes());
            expected.extend_from_slice(member.user_id.as_bytes());
            expected.push(wire_role);
            expected.extend_from_slice(&32u64.to_be_bytes());
            expected.extend_from_slice(&member.member_root_pk);
        }

        assert_eq!(encoded, expected);

        let mut h = Sha256::new();
        h.update(b"veil-v1-workspace-authority-hash\0");
        h.update(&expected);
        let expected_hash: [u8; 32] = h.finalize().into();

        assert_eq!(
            hash_workspace_authority_statement(&stmt).unwrap(),
            expected_hash
        );
        assert_eq!(
            verify_workspace_authority_statement(&stmt).unwrap(),
            expected_hash
        );

        let decoded =
            decode_workspace_authority_transcript(&encoded, stmt.signature, None).unwrap();
        assert_eq!(decoded, stmt);
    }

    #[test]
    fn utf8_byte_order_sorting_vs_case_and_multibyte() {
        let rsk = make_ed25519_key(0x41);
        // UTF-8 byte order: "dev_10" (0x31) < "dev_2" (0x32) < "dev_B" (0x42) < "dev_a" (0x61) < "dev_z" (0x7A) < "dev_é" (0xC3 0xA9)
        let ordered = vec![
            make_classical_entry("dev_10", RosterDeviceStatus::Active, 1, 100, None),
            make_classical_entry("dev_2", RosterDeviceStatus::Active, 2, 100, None),
            make_classical_entry("dev_B", RosterDeviceStatus::Active, 3, 100, None),
            make_classical_entry("dev_a", RosterDeviceStatus::Active, 4, 100, None),
            make_classical_entry("dev_z", RosterDeviceStatus::Active, 5, 100, None),
            make_classical_entry("dev_é", RosterDeviceStatus::Active, 6, 100, None),
        ];
        let valid = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_utf8".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 100,
                entries: ordered.clone(),
            },
            &rsk,
        )
        .unwrap();
        assert!(verify_device_roster_statement(&valid).is_ok());

        // Swap "dev_B" and "dev_a" -> must fail.
        let mut swapped_case = ordered.clone();
        swapped_case.swap(2, 3);
        assert!(
            sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: "usr_utf8".to_owned(),
                    root_generation: 1,
                    roster_seq: 1,
                    prev_hash: [0u8; 32],
                    issued_at: 100,
                    entries: swapped_case,
                },
                &rsk,
            )
            .is_err()
        );

        // Swap "dev_z" and "dev_é" -> must fail.
        let mut swapped_mb = ordered;
        swapped_mb.swap(4, 5);
        assert!(
            sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: "usr_utf8".to_owned(),
                    root_generation: 1,
                    roster_seq: 1,
                    prev_hash: [0u8; 32],
                    issued_at: 100,
                    entries: swapped_mb,
                },
                &rsk,
            )
            .is_err()
        );
    }

    #[test]
    fn roster_rejects_zero_fields_empty_ids_and_bad_format_version() {
        let rsk = make_ed25519_key(0x51);
        let base = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_1".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 100,
                entries: vec![],
            },
            &rsk,
        )
        .unwrap();

        for bad_ver in [0u16, 2u16] {
            let mut s = base.clone();
            s.format_version = bad_ver;
            assert!(matches!(
                encode_device_roster_transcript(&s),
                Err(CryptoError::UnsupportedFormat(_))
            ));
        }

        let mut s = base.clone();
        s.root_generation = 0;
        assert!(encode_device_roster_transcript(&s).is_err());

        let mut s = base.clone();
        s.roster_seq = 0;
        assert!(encode_device_roster_transcript(&s).is_err());

        let mut s = base.clone();
        s.user_id.clear();
        assert!(encode_device_roster_transcript(&s).is_err());

        let mut s = base;
        s.entries = vec![make_classical_entry(
            "",
            RosterDeviceStatus::Active,
            1,
            100,
            None,
        )];
        assert!(encode_device_roster_transcript(&s).is_err());
    }

    #[test]
    fn roster_rejects_prev_hash_seq_gap_rollback_and_overflow() {
        let rsk = make_ed25519_key(0x52);
        // Non-zero prev_hash at seq 1
        assert!(
            sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: "usr_1".to_owned(),
                    root_generation: 1,
                    roster_seq: 1,
                    prev_hash: [0xaa; 32],
                    issued_at: 100,
                    entries: vec![],
                },
                &rsk,
            )
            .is_err()
        );

        // All-zero prev_hash at seq 2
        assert!(
            sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: "usr_1".to_owned(),
                    root_generation: 1,
                    roster_seq: 2,
                    prev_hash: [0u8; 32],
                    issued_at: 101,
                    entries: vec![],
                },
                &rsk,
            )
            .is_err()
        );

        let s1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_1".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 100,
                entries: vec![],
            },
            &rsk,
        )
        .unwrap();
        let h1 = verify_device_roster_transition(None, &s1).unwrap();

        // Wrong prev_hash on transition
        let s2_bad_hash = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_1".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: [0xbb; 32],
                issued_at: 101,
                entries: vec![],
            },
            &rsk,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s2_bad_hash).is_err());

        // Sequence gap 1 -> 3
        let s3_gap = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_1".to_owned(),
                root_generation: 1,
                roster_seq: 3,
                prev_hash: h1,
                issued_at: 102,
                entries: vec![],
            },
            &rsk,
        )
        .unwrap();
        assert_eq!(
            verify_device_roster_transition(Some(&s1), &s3_gap),
            Err(CryptoError::SequenceMismatch {
                expected: 2,
                actual: 3
            })
        );

        // Same-seq equivocation 1 -> 1
        assert_eq!(
            verify_device_roster_transition(Some(&s1), &s1),
            Err(CryptoError::SequenceMismatch {
                expected: 2,
                actual: 1
            })
        );

        // Genesis with seq 2
        let s2 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_1".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 101,
                entries: vec![],
            },
            &rsk,
        )
        .unwrap();
        assert_eq!(
            verify_device_roster_transition(None, &s2),
            Err(CryptoError::SequenceMismatch {
                expected: 1,
                actual: 2
            })
        );

        // Rollback 2 -> 1
        assert_eq!(
            verify_device_roster_transition(Some(&s2), &s1),
            Err(CryptoError::SequenceMismatch {
                expected: 3,
                actual: 1
            })
        );

        // u64::MAX overflow
        let s_max = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_1".to_owned(),
                root_generation: 1,
                roster_seq: u64::MAX,
                prev_hash: [0x11; 32],
                issued_at: 101,
                entries: vec![],
            },
            &rsk,
        )
        .unwrap();
        assert_eq!(
            verify_device_roster_transition(Some(&s_max), &s2),
            Err(CryptoError::SequenceOverflow)
        );
    }

    #[test]
    fn roster_rejects_cross_user_cross_gen_and_intra_gen_root_pk_change() {
        let rsk1 = make_ed25519_key(0x61);
        let rsk2 = make_ed25519_key(0x62);
        let s1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_a".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 100,
                entries: vec![],
            },
            &rsk1,
        )
        .unwrap();
        let h1 = verify_device_roster_statement(&s1).unwrap();

        let s2_wrong_user = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_b".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 101,
                entries: vec![],
            },
            &rsk1,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s2_wrong_user).is_err());

        let s2_wrong_gen = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_a".to_owned(),
                root_generation: 2,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 101,
                entries: vec![],
            },
            &rsk1,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s2_wrong_gen).is_err());

        // Intra-generation root_pk swap (RPK_1 -> RPK_2 within root_generation 1)
        let s2_wrong_rpk = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_a".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 101,
                entries: vec![],
            },
            &rsk2,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s2_wrong_rpk).is_err());
    }

    #[test]
    fn roster_rejects_tombstone_mutation_across_all_7_fields_and_drops() {
        let rsk = make_ed25519_key(0x71);
        let dev_a = make_hybrid_entry("dev_a", RosterDeviceStatus::Revoked, 0x72, 1000, Some(2000));
        let dev_b = make_classical_entry("dev_b", RosterDeviceStatus::Active, 0x73, 1001, None);

        let s1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_tomb".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 2000,
                entries: vec![dev_a.clone(), dev_b.clone()],
            },
            &rsk,
        )
        .unwrap();
        let h1 = verify_device_roster_statement(&s1).unwrap();

        // Drop dev_a
        let s_drop_rev = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_tomb".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 2001,
                entries: vec![dev_b.clone()],
            },
            &rsk,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s_drop_rev).is_err());

        // Drop dev_b (active)
        let s_drop_act = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_tomb".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 2001,
                entries: vec![dev_a.clone()],
            },
            &rsk,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s_drop_act).is_err());

        let other_hybrid =
            make_hybrid_entry("dev_a", RosterDeviceStatus::Revoked, 0x74, 1000, Some(2000));

        // Mutate each of the 7 tombstone fields individually
        let mutations: Vec<DeviceRosterEntry> = vec![
            // 1. status (resurrection)
            DeviceRosterEntry {
                status: RosterDeviceStatus::Active,
                revoked_at: None,
                ..dev_a.clone()
            },
            // 2. kem_algorithm (and mlkem cleared)
            DeviceRosterEntry {
                kem_algorithm: RosterKemAlgorithm::X25519,
                public_key_mlkem: Vec::new(),
                ..dev_a.clone()
            },
            // 3. public_key_x25519
            DeviceRosterEntry {
                public_key_x25519: other_hybrid.public_key_x25519,
                ..dev_a.clone()
            },
            // 4. public_key_mlkem
            DeviceRosterEntry {
                public_key_mlkem: other_hybrid.public_key_mlkem,
                ..dev_a.clone()
            },
            // 5. device_signing_pk
            DeviceRosterEntry {
                device_signing_pk: other_hybrid.device_signing_pk,
                ..dev_a.clone()
            },
            // 6. enrolled_at
            DeviceRosterEntry {
                enrolled_at: 1005,
                ..dev_a.clone()
            },
            // 7. revoked_at
            DeviceRosterEntry {
                revoked_at: Some(2005),
                ..dev_a
            },
        ];

        for mutated in mutations {
            let s2 = sign_device_roster_statement(
                UnsignedDeviceRosterStatement {
                    user_id: "usr_tomb".to_owned(),
                    root_generation: 1,
                    roster_seq: 2,
                    prev_hash: h1,
                    issued_at: 2001,
                    entries: vec![mutated, dev_b.clone()],
                },
                &rsk,
            )
            .unwrap();
            assert!(verify_device_roster_transition(Some(&s1), &s2).is_err());
        }
    }

    #[test]
    fn roster_rejects_pq_downgrade_active_key_mutation_and_phase2_slots() {
        let rsk = make_ed25519_key(0x81);
        let dev_pq = make_hybrid_entry("dev_pq", RosterDeviceStatus::Active, 0x82, 100, None);
        let dev_cl = make_classical_entry("dev_cl", RosterDeviceStatus::Active, 0x83, 100, None);
        let other_pq = make_hybrid_entry("dev_pq", RosterDeviceStatus::Active, 0x84, 100, None);

        let s1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_pq".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 100,
                entries: vec![dev_cl.clone(), dev_pq.clone()],
            },
            &rsk,
        )
        .unwrap();
        let h1 = verify_device_roster_statement(&s1).unwrap();

        // PQ downgrade X25519MlKem768 -> X25519
        let downgraded = DeviceRosterEntry {
            kem_algorithm: RosterKemAlgorithm::X25519,
            public_key_mlkem: Vec::new(),
            ..dev_pq.clone()
        };
        let s_down = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_pq".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 101,
                entries: vec![dev_cl.clone(), downgraded],
            },
            &rsk,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s_down).is_err());

        // Upgrade X25519 -> X25519MlKem768 on existing device_id also rejected (immutable key)
        let upgraded = DeviceRosterEntry {
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_mlkem: other_pq.public_key_mlkem.clone(),
            ..dev_cl.clone()
        };
        let s_up = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_pq".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 101,
                entries: vec![upgraded, dev_pq.clone()],
            },
            &rsk,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s_up).is_err());

        // Mutate device_signing_pk while revoking dev_pq
        let bad_revoke = DeviceRosterEntry {
            status: RosterDeviceStatus::Revoked,
            revoked_at: Some(200),
            device_signing_pk: other_pq.device_signing_pk,
            ..dev_pq.clone()
        };
        let s_bad_rev = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_pq".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 200,
                entries: vec![dev_cl, bad_revoke],
            },
            &rsk,
        )
        .unwrap();
        assert!(verify_device_roster_transition(Some(&s1), &s_bad_rev).is_err());

        // Phase-2 sig_alg = Ed25519MlDsa65 fail-closed
        let mut s_p2 = s1.clone();
        s_p2.signature_algorithm = SigningAlgorithm::Ed25519MlDsa65;
        assert!(matches!(
            verify_device_roster_statement(&s_p2),
            Err(CryptoError::UnsupportedFormat(_))
        ));

        // Spurious pq_signature on Ed25519
        let mut s_spurious = s1;
        s_spurious.pq_signature = Some(vec![0u8; ML_DSA_65_SIGNATURE_LEN]);
        assert!(verify_device_roster_statement(&s_spurious).is_err());
    }

    #[test]
    fn roster_decoder_rejects_oom_entry_count_truncated_and_trailing_bytes() {
        let rsk = make_ed25519_key(0x91);
        let s1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_dec".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 100,
                entries: vec![make_classical_entry(
                    "dev_1",
                    RosterDeviceStatus::Active,
                    0x92,
                    100,
                    None,
                )],
            },
            &rsk,
        )
        .unwrap();
        let encoded = encode_device_roster_transcript(&s1).unwrap();

        // Truncated at every single boundary
        for cut in [0, 10, 31, 32, 35, 60, encoded.len() - 1] {
            assert_eq!(
                decode_device_roster_transcript(&encoded[..cut], s1.signature, None),
                Err(CryptoError::TruncatedStream)
            );
        }

        // Trailing garbage byte
        let mut trailing = encoded.clone();
        trailing.push(0x00);
        assert!(matches!(
            decode_device_roster_transcript(&trailing, s1.signature, None),
            Err(CryptoError::MalformedStream(_))
        ));

        // Crafted entry_count = u32::MAX (OOM guard)
        let mut oom = Vec::new();
        oom.extend_from_slice(DEVICE_ROSTER_STATEMENT_DOMAIN);
        oom.extend_from_slice(&1u16.to_be_bytes());
        oom.push(1u8);
        append_len_prefixed(&mut oom, b"usr_dec");
        oom.extend_from_slice(&1u64.to_be_bytes());
        oom.extend_from_slice(&1u64.to_be_bytes());
        oom.extend_from_slice(&[0u8; 32]);
        append_len_prefixed(&mut oom, &s1.root_pk);
        oom.extend_from_slice(&100i64.to_be_bytes());
        oom.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            decode_device_roster_transcript(&oom, s1.signature, None),
            Err(CryptoError::TruncatedStream)
        );
    }

    #[test]
    fn roster_valid_multi_step_chain_lifecycle() {
        let rsk = make_ed25519_key(0xA1);
        let s1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_life".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 100,
                entries: vec![],
            },
            &rsk,
        )
        .unwrap();
        let h1 = hash_device_roster_statement(&s1).unwrap();

        let dev_a = make_hybrid_entry("dev_a", RosterDeviceStatus::Active, 0xA2, 101, None);
        let s2 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_life".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: h1,
                issued_at: 101,
                entries: vec![dev_a.clone()],
            },
            &rsk,
        )
        .unwrap();
        let h2 = hash_device_roster_statement(&s2).unwrap();

        let dev_b = make_classical_entry("dev_b", RosterDeviceStatus::Active, 0xA3, 102, None);
        let s3 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_life".to_owned(),
                root_generation: 1,
                roster_seq: 3,
                prev_hash: h2,
                issued_at: 102,
                entries: vec![dev_a.clone(), dev_b.clone()],
            },
            &rsk,
        )
        .unwrap();
        let h3 = hash_device_roster_statement(&s3).unwrap();

        let dev_b_revoked = DeviceRosterEntry {
            status: RosterDeviceStatus::Revoked,
            revoked_at: Some(103),
            ..dev_b
        };
        let s4 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_life".to_owned(),
                root_generation: 1,
                roster_seq: 4,
                prev_hash: h3,
                issued_at: 103,
                entries: vec![dev_a.clone(), dev_b_revoked.clone()],
            },
            &rsk,
        )
        .unwrap();
        let h4 = hash_device_roster_statement(&s4).unwrap();

        let dev_c = make_hybrid_entry("dev_c", RosterDeviceStatus::Active, 0xA4, 104, None);
        let s5 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_life".to_owned(),
                root_generation: 1,
                roster_seq: 5,
                prev_hash: h4,
                issued_at: 104,
                entries: vec![dev_a, dev_b_revoked, dev_c],
            },
            &rsk,
        )
        .unwrap();
        let h5 = hash_device_roster_statement(&s5).unwrap();

        let head = verify_device_roster_chain(&[s1, s2, s3, s4, s5]).unwrap();
        assert_eq!(head, h5);
    }

    #[test]
    fn authority_enforces_genesis_wk_version_immutability_and_last_owner() {
        let owner1 = make_ed25519_key(0xB1);
        let admin = make_ed25519_key(0xB2);

        // genesis_wk_version == 0 rejected
        assert!(
            sign_workspace_authority_statement(
                UnsignedWorkspaceAuthorityStatement {
                    workspace_id: "ws_1".to_owned(),
                    authority_seq: 1,
                    genesis_wk_version: 0,
                    prev_hash: [0u8; 32],
                    signer_user_id: "usr_owner1".to_owned(),
                    issued_at: 100,
                    members: vec![make_member(
                        "usr_owner1",
                        WorkspaceAuthorityRole::Owner,
                        &owner1
                    )],
                },
                &owner1,
            )
            .is_err()
        );

        // Genesis with zero Owners -> LastWorkspaceOwner
        let raw_no_owner = sign_raw_authority_statement(
            WorkspaceAuthorityStatement {
                format_version: 1,
                signature_algorithm: SigningAlgorithm::Ed25519,
                workspace_id: "ws_1".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_admin".to_owned(),
                signer_root_pk: admin.verifying_key().unwrap().as_bytes().to_vec(),
                issued_at: 100,
                members: vec![make_member(
                    "usr_admin",
                    WorkspaceAuthorityRole::Admin,
                    &admin,
                )],
                signature: Ed25519Signature::from_bytes([0u8; 64]),
                pq_signature: None,
            },
            &admin,
        );
        assert_eq!(
            verify_workspace_authority_statement(&raw_no_owner),
            Err(CryptoError::LastWorkspaceOwner)
        );

        // Valid migrated genesis at genesis_wk_version = 7
        let s1 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_migrated".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 7,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_owner1".to_owned(),
                issued_at: 100,
                members: vec![
                    make_member("usr_admin", WorkspaceAuthorityRole::Admin, &admin),
                    make_member("usr_owner1", WorkspaceAuthorityRole::Owner, &owner1),
                ],
            },
            &owner1,
        )
        .unwrap();
        let h1 = verify_workspace_authority_transition(None, &s1).unwrap();

        // Mutating genesis_wk_version from 7 -> 8 at seq 2 MUST fail
        let s2_bad_gwk = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_migrated".to_owned(),
                authority_seq: 2,
                genesis_wk_version: 8,
                prev_hash: h1,
                signer_user_id: "usr_owner1".to_owned(),
                issued_at: 101,
                members: s1.members.clone(),
            },
            &owner1,
        )
        .unwrap();
        assert!(verify_workspace_authority_transition(Some(&s1), &s2_bad_gwk).is_err());

        // Owner removing sole Owner -> LastWorkspaceOwner
        let s2_remove_last_owner = sign_raw_authority_statement(
            WorkspaceAuthorityStatement {
                format_version: 1,
                signature_algorithm: SigningAlgorithm::Ed25519,
                workspace_id: "ws_migrated".to_owned(),
                authority_seq: 2,
                genesis_wk_version: 7,
                prev_hash: h1,
                signer_user_id: "usr_owner1".to_owned(),
                signer_root_pk: owner1.verifying_key().unwrap().as_bytes().to_vec(),
                issued_at: 101,
                members: vec![make_member(
                    "usr_admin",
                    WorkspaceAuthorityRole::Admin,
                    &admin,
                )],
                signature: Ed25519Signature::from_bytes([0u8; 64]),
                pq_signature: None,
            },
            &owner1,
        );
        assert_eq!(
            verify_workspace_authority_transition(Some(&s1), &s2_remove_last_owner),
            Err(CryptoError::LastWorkspaceOwner)
        );
    }

    #[test]
    fn authority_rbac_admin_delegation_owner_protection_and_self_transitions() {
        let owner1 = make_ed25519_key(0xC1);
        let owner2 = make_ed25519_key(0xC2);
        let owner1_new = make_ed25519_key(0xC3);
        let admin = make_ed25519_key(0xC4);
        let editor = make_ed25519_key(0xC5);
        let viewer = make_ed25519_key(0xC6);
        let outsider = make_ed25519_key(0xC7);

        // Genesis signed by Admin (even though an Owner exists) -> AuthorityPermissionDenied
        let bad_gen_admin = sign_raw_authority_statement(
            WorkspaceAuthorityStatement {
                format_version: 1,
                signature_algorithm: SigningAlgorithm::Ed25519,
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_admin".to_owned(),
                signer_root_pk: admin.verifying_key().unwrap().as_bytes().to_vec(),
                issued_at: 100,
                members: vec![
                    make_member("usr_admin", WorkspaceAuthorityRole::Admin, &admin),
                    make_member("usr_owner1", WorkspaceAuthorityRole::Owner, &owner1),
                ],
                signature: Ed25519Signature::from_bytes([0u8; 64]),
                pq_signature: None,
            },
            &admin,
        );
        assert!(matches!(
            verify_workspace_authority_statement(&bad_gen_admin),
            Err(CryptoError::AuthorityPermissionDenied(_))
        ));

        // Valid genesis with owner1 + admin + viewer
        let s1 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_owner1".to_owned(),
                issued_at: 100,
                members: vec![
                    make_member("usr_admin", WorkspaceAuthorityRole::Admin, &admin),
                    make_member("usr_owner1", WorkspaceAuthorityRole::Owner, &owner1),
                    make_member("usr_viewer", WorkspaceAuthorityRole::Viewer, &viewer),
                ],
            },
            &owner1,
        )
        .unwrap();
        let h1 = verify_workspace_authority_transition(None, &s1).unwrap();

        // Admin adds Editor -> SUCCEEDS
        let s2 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 2,
                genesis_wk_version: 1,
                prev_hash: h1,
                signer_user_id: "usr_admin".to_owned(),
                issued_at: 101,
                members: vec![
                    make_member("usr_admin", WorkspaceAuthorityRole::Admin, &admin),
                    make_member("usr_editor", WorkspaceAuthorityRole::Editor, &editor),
                    make_member("usr_owner1", WorkspaceAuthorityRole::Owner, &owner1),
                    make_member("usr_viewer", WorkspaceAuthorityRole::Viewer, &viewer),
                ],
            },
            &admin,
        )
        .unwrap();
        let h2 = verify_workspace_authority_transition(Some(&s1), &s2).unwrap();

        // Admin attempts to add Owner -> AuthorityPermissionDenied
        let admin_add_owner = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 3,
                genesis_wk_version: 1,
                prev_hash: h2,
                signer_user_id: "usr_admin".to_owned(),
                issued_at: 102,
                members: vec![
                    make_member("usr_admin", WorkspaceAuthorityRole::Admin, &admin),
                    make_member("usr_editor", WorkspaceAuthorityRole::Editor, &editor),
                    make_member("usr_owner1", WorkspaceAuthorityRole::Owner, &owner1),
                    make_member("usr_owner2", WorkspaceAuthorityRole::Owner, &owner2),
                    make_member("usr_viewer", WorkspaceAuthorityRole::Viewer, &viewer),
                ],
            },
            &admin,
        )
        .unwrap();
        assert!(matches!(
            verify_workspace_authority_transition(Some(&s2), &admin_add_owner),
            Err(CryptoError::AuthorityPermissionDenied(_))
        ));

        // Admin attempts to mutate Owner's member_root_pk -> AuthorityPermissionDenied
        let admin_swap_owner_pk = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 3,
                genesis_wk_version: 1,
                prev_hash: h2,
                signer_user_id: "usr_admin".to_owned(),
                issued_at: 102,
                members: vec![
                    make_member("usr_admin", WorkspaceAuthorityRole::Admin, &admin),
                    make_member("usr_editor", WorkspaceAuthorityRole::Editor, &editor),
                    make_member("usr_owner1", WorkspaceAuthorityRole::Owner, &owner1_new),
                    make_member("usr_viewer", WorkspaceAuthorityRole::Viewer, &viewer),
                ],
            },
            &admin,
        )
        .unwrap();
        assert!(matches!(
            verify_workspace_authority_transition(Some(&s2), &admin_swap_owner_pk),
            Err(CryptoError::AuthorityPermissionDenied(_))
        ));

        // Admin attempts to remove sole Owner -> AuthorityPermissionDenied (NOT LastWorkspaceOwner!)
        let admin_remove_sole_owner = sign_raw_authority_statement(
            WorkspaceAuthorityStatement {
                format_version: 1,
                signature_algorithm: SigningAlgorithm::Ed25519,
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 3,
                genesis_wk_version: 1,
                prev_hash: h2,
                signer_user_id: "usr_admin".to_owned(),
                signer_root_pk: admin.verifying_key().unwrap().as_bytes().to_vec(),
                issued_at: 102,
                members: vec![make_member(
                    "usr_admin",
                    WorkspaceAuthorityRole::Admin,
                    &admin,
                )],
                signature: Ed25519Signature::from_bytes([0u8; 64]),
                pq_signature: None,
            },
            &admin,
        );
        assert!(matches!(
            verify_workspace_authority_transition(Some(&s2), &admin_remove_sole_owner),
            Err(CryptoError::AuthorityPermissionDenied(_))
        ));

        // Editor / Viewer / Outsider cannot sign transitions -> AuthorityPermissionDenied
        for (uid, key) in [
            ("usr_editor", &editor),
            ("usr_viewer", &viewer),
            ("usr_outsider", &outsider),
        ] {
            let attempt = sign_workspace_authority_statement(
                UnsignedWorkspaceAuthorityStatement {
                    workspace_id: "ws_rbac".to_owned(),
                    authority_seq: 3,
                    genesis_wk_version: 1,
                    prev_hash: h2,
                    signer_user_id: uid.to_owned(),
                    issued_at: 102,
                    members: s2.members.clone(),
                },
                key,
            )
            .unwrap();
            assert!(matches!(
                verify_workspace_authority_transition(Some(&s2), &attempt),
                Err(CryptoError::AuthorityPermissionDenied(_))
            ));
        }

        // Owner signing with wrong root key (signer_root_pk mismatch vs prev.members) -> rejected
        let wrong_rsk_owner = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 3,
                genesis_wk_version: 1,
                prev_hash: h2,
                signer_user_id: "usr_owner1".to_owned(),
                issued_at: 102,
                members: s2.members.clone(),
            },
            &owner1_new,
        )
        .unwrap();
        assert!(verify_workspace_authority_transition(Some(&s2), &wrong_rsk_owner).is_err());

        // Owner1 adds Owner2, rotates own root_pk, then Owner1 removes self -> full chain valid!
        let s3 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 3,
                genesis_wk_version: 1,
                prev_hash: h2,
                signer_user_id: "usr_owner1".to_owned(),
                issued_at: 102,
                members: vec![
                    make_member("usr_admin", WorkspaceAuthorityRole::Admin, &admin),
                    make_member("usr_owner1", WorkspaceAuthorityRole::Owner, &owner1_new),
                    make_member("usr_owner2", WorkspaceAuthorityRole::Owner, &owner2),
                ],
            },
            &owner1,
        )
        .unwrap();
        let h3 = verify_workspace_authority_transition(Some(&s2), &s3).unwrap();

        // Owner1 (now using owner1_new!) removes self while Owner2 remains -> SUCCEEDS
        let s4 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: "ws_rbac".to_owned(),
                authority_seq: 4,
                genesis_wk_version: 1,
                prev_hash: h3,
                signer_user_id: "usr_owner1".to_owned(),
                issued_at: 103,
                members: vec![
                    make_member("usr_admin", WorkspaceAuthorityRole::Admin, &admin),
                    make_member("usr_owner2", WorkspaceAuthorityRole::Owner, &owner2),
                ],
            },
            &owner1_new,
        )
        .unwrap();
        let h4 = verify_workspace_authority_transition(Some(&s3), &s4).unwrap();

        let head = verify_workspace_authority_chain(&[s1, s2, s3, s4]).unwrap();
        assert_eq!(head, h4);
    }
}
