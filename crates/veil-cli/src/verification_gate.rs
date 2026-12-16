//! Reusable 3-Phase ADR-005 §3.2.3 Mandatory Pre-Publish Verification Gate and Signed
//! Recipient Device Roster Verifier shared by `veil-cli` and `veil-desktop`.
//!
//! # Architecture (3-Phase Split for Zero-Await Secret Hygiene & `spawn_blocking` Purity)
//! 1. **Phase 1 ([`prefetch_and_verify_workspace_epoch_metadata`]) — Async, ZERO plaintext `WKEK` in RAM:**
//!    - Evaluates the rolling-compatibility & anti-stripping matrix.
//!    - Fetches & verifies the full `WorkspaceAuthorityStatement[1..=N]` chain against
//!      `WorkspaceStateStore` v2 pins (`verify_workspace_authority_chain` + `ConstantTimeEq`).
//!    - Fetches & verifies the bounded `WkekEpochCommitment` chain (`<= 1024` hops), resolving
//!      each commitment signer via `GET /v1/workspaces/{ws}/historical-signers/{uid}/roster`
//!      anchored strictly in `WorkspaceAuthorityStatement[c.authority_seq].member_root_pk`.
//!    - Enforces **Path A** (active epoch MUST have an `Active` signer device in its latest
//!      verified roster; revoked active-epoch signer fails closed with `WKEK_COMMITMENT_INVALID`)
//!      vs **Path B** (stale epoch may be signed by a now-revoked device strictly iff it was
//!      `Active` at `(signer_root_generation, signer_roster_seq)` AND `key_chain` continuity holds).
//!    - Enforces server-independent `wrap_posture == StrictPqHybrid` when `require_pq == true`.
//!    - Downloads the encrypted `WorkspaceManifest` blob bytes (if a storage backend is supplied)
//!      strictly BEFORE any `WKEK` is unwrapped.
//! 2. **Phase 2 ([`verify_and_unwrap_prefetched_epoch`]) — 100% Synchronous, ZERO `.await`, ZERO disk I/O:**
//!    - Unwraps `WKEK(v)` into an `op_registry`-tracked swap-pinned [`SecretBuffer`].
//!    - Verifies `head_commitment.verify_wkek_key_commitment(&wkek)` (HKDF-SHA256 inside
//!      `SecretBuffer::with_lock` + `ConstantTimeEq`) and `payload_cipher_suite` binding.
//!    - Decrypts `EncryptedWorkspaceManifest` under `WKEK(v)` before returning.
//!    - For Path B stale revoked signers when `v > local_highest_wk`: walks `WorkspaceManifest.key_chain`
//!      back to `local_highest_wk` via [`resolve_workspace_key_version`] and proves HKDF key
//!      confirmation against the locally pinned baseline commitment (failing closed on any mismatch
//!      EVEN IF `confirm_revoked_signer == true`), then scrubs the resolved historical key.
//!    - For `RotateWkekRecovery { confirm_revoked_signer: false }` on a stale revoked signer:
//!      purges ALL handles, calls [`scrub_stack_frame`], and returns
//!      [`VerificationGateError::StaleRevokedSignerConfirmationRequired`] carrying
//!      [`StaleRevokedSignerWarning`].
//! 3. **Phase 3 ([`persist_verified_epoch_pins`]) — Synchronous Disk I/O (CLI direct; Desktop via `spawn_blocking`):**
//!    - Atomically persists dirty [`IdentityPinsSnapshot`] updates and [`WorkspaceStateStore`] v2 pins.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, DeviceRosterEntry, DeviceRosterStatement, Ed25519VerifyingKey,
    EncryptedWorkspaceManifest, HybridPublicKey, MemoryLockPolicy, MlKem768PublicKey, PayloadKey,
    PurgeRegistry, RosterDeviceStatus, RosterKemAlgorithm, SecretBuffer, SharedSecretHandle,
    SigningAlgorithm, WkekEpochCommitment, WkekWrapPosture, WorkspaceAuthorityRole,
    WorkspaceAuthorityStatement, WorkspaceManifest, X25519PublicKey, constant_time_eq_digest,
    hash_workspace_authority_statement, resolve_workspace_key_version, scrub_stack_frame,
    verify_device_roster_chain, verify_wkek_epoch_commitment_against_prev_pin,
    verify_wkek_key_commitment, verify_workspace_authority_chain,
};
use veil_storage::{BlobAddress, BlobId, StorageBackend, VersionToken};

use crate::client::{
    AccountRootIdentitySummaryDto, DeviceRosterStatementDto, KeyEnvelopeAccessResponseDto,
    VeilApiClient, WKEK_EPOCH_STATUS_ACTIVE, WKEK_EPOCH_STATUS_STALE,
};
use crate::commands::MAX_MANIFEST_BLOB_BYTES;
use crate::commitment::{
    extract_and_cross_check_blob_commitment, verify_fetched_blob_commitment_sync,
    verify_opened_manifest_commitment_sync,
};
use crate::envelope_codec::{
    RecipientDevicePublicKey, WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    envelope_is_pq_hybrid, find_active_device_envelope, unwrap_workspace_key_from_server,
};
use crate::error::{
    CliError, ERR_BLOB_ROLLBACK_DETECTED, ERR_DEVICE_ROSTER_EQUIVOCATION,
    ERR_DEVICE_ROSTER_ROLLBACK, ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH,
    ERR_MANIFEST_ROLLBACK_DETECTED, ERR_PQ_HYBRID_KEM_REQUIRED, ERR_SIGNED_AUTHORITY_REQUIRED,
    ERR_WKEK_COMMITMENT_INVALID, ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED,
    ERR_WORKSPACE_AUTHORITY_INVALID,
};
use crate::identity_pins::{
    DirectoryDeviceView, IdentityPinStore, IdentityPinsSnapshot,
    verify_directory_devices_against_roster,
};
use crate::keystore::{EncryptedDeviceKeystore, UnlockedDeviceKeypair};
use crate::session::{LocalSession, SessionStore};
use crate::workspace_state::{
    LocalWorkspaceStateV2, ResourceCommitmentPinV2, WorkspaceSecurityPinV2, WorkspaceStateStore,
    merge_single_resource_commitment_pin,
};

/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_WORKSPACE_AUTHORITY_INVALID: &str = ERR_WORKSPACE_AUTHORITY_INVALID;
/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_WKEK_COMMITMENT_INVALID: &str = ERR_WKEK_COMMITMENT_INVALID;
/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_IDENTITY_KEY_MISMATCH: &str = ERR_IDENTITY_KEY_MISMATCH;
/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_DEVICE_ROSTER_ROLLBACK: &str = ERR_DEVICE_ROSTER_ROLLBACK;
/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_DEVICE_ROSTER_EQUIVOCATION: &str = ERR_DEVICE_ROSTER_EQUIVOCATION;
/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_DEVICE_ROSTER_UNVERIFIED: &str = ERR_DEVICE_ROSTER_UNVERIFIED;
/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_SIGNED_AUTHORITY_REQUIRED: &str = ERR_SIGNED_AUTHORITY_REQUIRED;
/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_PQ_HYBRID_KEM_REQUIRED: &str = ERR_PQ_HYBRID_KEM_REQUIRED;
/// Canonical error code alias exported for downstream consumers (`veil-desktop`).
pub const CODE_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED: &str =
    ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED;

/// Hard `DoS` ceiling on WKEK epoch commitment chain hops walked in a single verification pass.
pub const MAX_WKEK_COMMITMENT_CHAIN_HOPS: usize = veil_crypto::MAX_WORKSPACE_KEY_CHAIN_LINKS;

/// Strict verification mode separating Path A (active writes/adoption) from Path B
/// (stale/historical read-only unwrap and `rotate-wkek` recovery).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochVerificationMode {
    /// **Path A (storage-backed):** Active-epoch writes (`encrypt`, `update`, `rotate-all`,
    /// Desktop document writes). Requires `wkek_epoch_status == "active"`, signer device `Active`
    /// in its latest verified `DeviceRosterStatement`, AND mandatory encrypted manifest decrypt
    /// (`manifest_bytes.is_some()`).
    ActiveWrite {
        /// When `true`, requires `head_commitment.wrap_posture == StrictPqHybrid` independently
        /// of any unsigned server boolean.
        require_pq: bool,
    },
    /// **Path A (metadata/key-share):** Active-epoch manifest/member/device sharing (`add-member`,
    /// `add-device`, manifest `share`, Desktop pairing grant). Enforces the same Path A active
    /// epoch, signer liveness, and PQ rules as [`Self::ActiveWrite`], decrypts the manifest when
    /// storage is configured, and permits `manifest_bytes == None` ONLY when storage is unconfigured.
    ActiveManifestShare {
        /// When `true`, requires `head_commitment.wrap_posture == StrictPqHybrid` independently
        /// of any unsigned server boolean.
        require_pq: bool,
    },
    /// **Path B1:** Read-only unwrap (`list`, `open`, `status`, Desktop read-only view).
    /// Enforces Path A active-signer rules if `wkek_epoch_status == "active"`; permits Path B
    /// historical revoked signer + `key_chain` continuity ONLY if `wkek_epoch_status == "stale"`.
    ReadOnlyUnwrap,
    /// **Path B2:** `rotate-wkek` transition recovery (`veil workspace rotate-wkek`, Desktop
    /// `rotate_workspace_wkek`). Enforces Path A if `"active"`; permits Path B historical revoked
    /// signer + `key_chain` continuity when `"stale"`, failing with
    /// [`VerificationGateError::StaleRevokedSignerConfirmationRequired`] unless
    /// `confirm_revoked_signer` is `true`.
    RotateWkekRecovery {
        /// Explicit operator confirmation to recover a stale epoch signed by a now-revoked device.
        confirm_revoked_signer: bool,
    },
}

impl EpochVerificationMode {
    /// Returns `true` for Path A active-epoch write/share modes.
    #[must_use]
    pub const fn is_active_path(self) -> bool {
        matches!(
            self,
            Self::ActiveWrite { .. } | Self::ActiveManifestShare { .. }
        )
    }

    /// Returns `true` when the caller explicitly requested strict post-quantum hybrid posture.
    #[must_use]
    pub const fn requires_pq(self) -> bool {
        matches!(
            self,
            Self::ActiveWrite { require_pq: true } | Self::ActiveManifestShare { require_pq: true }
        )
    }

    /// Returns `true` when signed-mode verification MUST decrypt the encrypted workspace manifest
    /// (`manifest_bytes.is_some()`) before releasing `WKEK`.
    #[must_use]
    pub const fn requires_manifest_decrypt(self) -> bool {
        matches!(self, Self::ActiveWrite { .. })
    }
}

/// Non-secret warning metadata emitted when recovering or inspecting a stale `WKEK` epoch whose
/// commitment was signed by a device that has since been revoked (ADR-005 §3.2.3 Path B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleRevokedSignerWarning {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Stale workspace key version (`wk_version`).
    pub wk_version: u32,
    /// User identifier of the Owner/Admin who signed the stale commitment.
    pub signer_user_id: String,
    /// Device identifier that signed the stale commitment (now revoked).
    pub signer_device_id: String,
    /// Signer's root key generation at signing time.
    pub signer_root_generation: u64,
    /// Signer's roster sequence at signing time (where `signer_device_id` was `Active`).
    pub signer_roster_seq: u64,
    /// Optional revocation timestamp (UTC Unix seconds) from the signer's latest roster tombstone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
}

/// Rich structured error returned by the §3.2.3 Pre-Publish Verification Gate.
#[derive(Debug)]
pub enum VerificationGateError {
    /// Fail-closed cryptographic or policy verification failure carrying a canonical ADR-005 code.
    Security {
        /// Stable machine-readable ADR-005 error code.
        code: &'static str,
        /// Safe, secret-free diagnostic message.
        message: String,
    },
    /// Path B `rotate-wkek` operator confirmation gate: stale epoch was signed by a now-revoked
    /// device (valid historical signature + `key_chain` verified), awaiting explicit confirmation.
    StaleRevokedSignerConfirmationRequired {
        /// Structured signer/revocation metadata for CLI stderr warning or Desktop modal.
        warning: Box<StaleRevokedSignerWarning>,
        /// Safe operator-facing explanation.
        message: String,
    },
    /// Underlying transport, storage, crypto, or CLI error.
    Cli(CliError),
}

impl VerificationGateError {
    /// Returns the canonical ADR-005 error code if this error is a structured security or
    /// confirmation error (or a coded `CliError`).
    #[must_use]
    pub fn error_code(&self) -> Option<&str> {
        match self {
            Self::Security { code, .. } => Some(code),
            Self::StaleRevokedSignerConfirmationRequired { .. } => {
                Some(CODE_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED)
            }
            Self::Cli(err) => err.error_code(),
        }
    }

    /// Converts this gate error into a [`CliError`] (preserving exact error code prefixes inside
    /// `CliError::CapabilityDenied` and keeping `is_definitive_server_rejection() == false`).
    #[must_use]
    pub fn into_cli_error(self) -> CliError {
        match self {
            Self::Security { code, message } => CliError::security_code(code, message),
            Self::StaleRevokedSignerConfirmationRequired { message, .. } => {
                CliError::security_code(
                    CODE_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED,
                    message,
                )
            }
            Self::Cli(err) => err,
        }
    }
}

impl fmt::Display for VerificationGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Security { code, message } => write!(f, "{code}: {message}"),
            Self::StaleRevokedSignerConfirmationRequired { message, .. } => {
                write!(
                    f,
                    "{CODE_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED}: {message}"
                )
            }
            Self::Cli(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for VerificationGateError {}

impl From<CliError> for VerificationGateError {
    fn from(err: CliError) -> Self {
        Self::Cli(err)
    }
}

impl From<VerificationGateError> for CliError {
    fn from(err: VerificationGateError) -> Self {
        err.into_cli_error()
    }
}

/// Verified non-secret offline baseline commitment tuple parsed from `WorkspaceSecurityPinV2`
/// so Path B `key_chain` continuity can verify `WKEK(local_highest_wk)` even offline.
#[derive(Debug, Clone)]
struct OfflineBaselineCommitmentPin {
    wk_version: u32,
    prev_commitment_hash: [u8; 32],
    authority_seq: u64,
    authority_statement_hash: [u8; 32],
    wrap_posture: WkekWrapPosture,
    payload_cipher_suite: CipherSuite,
    recipient_devices_hash: [u8; 32],
    wkek_key_commitment: [u8; 32],
}

impl OfflineBaselineCommitmentPin {
    fn from_security_pin(pin: &WorkspaceSecurityPinV2) -> Option<Self> {
        let wk_version = pin.highest_wk_version?;
        let authority_seq = pin.last_wkek_authority_seq?;
        let prev_commitment_hash =
            decode_hex_32_opt(pin.last_wkek_prev_commitment_hash_hex.as_deref()?)?;
        let authority_statement_hash =
            decode_hex_32_opt(pin.last_wkek_authority_statement_hash_hex.as_deref()?)?;
        let wrap_posture =
            WkekWrapPosture::from_str_name(pin.last_wkek_wrap_posture.as_deref()?).ok()?;
        let payload_cipher_suite =
            CipherSuite::from_str_name(pin.last_wkek_payload_cipher_suite.as_deref()?)?;
        let recipient_devices_hash =
            decode_hex_32_opt(pin.last_wkek_recipient_devices_hash_hex.as_deref()?)?;
        let wkek_key_commitment = decode_hex_32_opt(pin.last_wkek_key_commitment_hex.as_deref()?)?;
        Some(Self {
            wk_version,
            prev_commitment_hash,
            authority_seq,
            authority_statement_hash,
            wrap_posture,
            payload_cipher_suite,
            recipient_devices_hash,
            wkek_key_commitment,
        })
    }

    fn verify_wkek(&self, workspace_id: &str, wkek: &SecretBuffer) -> Result<(), CliError> {
        verify_wkek_key_commitment(
            wkek,
            workspace_id,
            self.wk_version,
            &self.prev_commitment_hash,
            self.authority_seq,
            &self.authority_statement_hash,
            self.wrap_posture,
            self.payload_cipher_suite,
            &self.recipient_devices_hash,
            &self.wkek_key_commitment,
        )
        .map_err(|err| {
            CliError::security_code(
                CODE_WKEK_COMMITMENT_INVALID,
                format!("pinned baseline WKEK key confirmation failed: {err}"),
            )
        })
    }
}

/// 100% non-secret output of Phase 1 ([`prefetch_and_verify_workspace_epoch_metadata`]).
///
/// Holds ZERO plaintext `WKEK` or decrypted manifest bytes so Phase 1 can run asynchronously
/// across HTTP and blind-storage `.await` points with complete memory-hygiene compliance.
#[derive(Debug, Clone)]
pub struct PrefetchedWorkspaceEpoch {
    /// Target workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Verification mode evaluated in Phase 1 and enforced in Phase 2.
    pub mode: EpochVerificationMode,
    /// Verified ephemeral manifest envelope retrieval response from `veil-server`.
    pub retrieved: KeyEnvelopeAccessResponseDto,
    /// `true` when the workspace has a verified signed `WorkspaceAuthorityStatement` chain.
    pub signed_mode: bool,
    /// Verified contiguous `WorkspaceAuthorityStatement[1..=latest_authority_seq]` chain.
    pub verified_authority_chain: Vec<WorkspaceAuthorityStatement>,
    /// Canonical 32-byte hashes corresponding 1:1 with `verified_authority_chain`.
    pub verified_authority_hashes: Vec<[u8; 32]>,
    /// Verified immutable `genesis_wk_version` (when `signed_mode == true`).
    pub genesis_wk_version: Option<u32>,
    /// Verified head `WkekEpochCommitment[retrieved.current_key_version]` (if present).
    pub head_commitment: Option<WkekEpochCommitment>,
    /// Canonical 32-byte hash of `head_commitment`.
    pub head_commitment_hash: Option<[u8; 32]>,
    /// Canonical 32-byte hash of `WkekEpochCommitment[genesis_wk_version]` (when observed).
    pub genesis_commitment_hash: Option<[u8; 32]>,
    /// Local previously pinned `highest_wk_version` (for Path B `key_chain` continuity).
    pub local_highest_wk_version: Option<u32>,
    /// Hash-verified `WkekEpochCommitment[local_highest_wk_version]` fetched in Phase 1.
    pub pinned_baseline_commitment: Option<WkekEpochCommitment>,
    offline_pinned_baseline: Option<OfflineBaselineCommitmentPin>,
    /// Non-`None` iff Path B encountered a stale epoch whose head commitment was signed by a
    /// device that was `Active` at signing time and is now `Revoked`.
    pub stale_revoked_signer_warning: Option<StaleRevokedSignerWarning>,
    /// Downloaded encrypted `WorkspaceManifest` ciphertext bytes (when storage backend provided).
    pub manifest_bytes: Option<Vec<u8>>,
    /// Actual blind-storage blob ID returned by storage for `manifest_bytes` (ADR-005 §3.5.3).
    pub manifest_actual_blob_id: Option<String>,
    /// Optimistic-concurrency storage version token of the downloaded manifest blob.
    pub manifest_version_token: Option<VersionToken>,
    /// Previously persisted local manifest commitment pin from `WorkspaceStateStore` v2.
    pub local_manifest_pin: Option<ResourceCommitmentPinV2>,
    /// Prefetched historical signer device roster for the manifest's `BlobFreshnessCommitment`
    /// signer (populated in Phase 1 so Phase 2 stays 100% synchronous with zero `.await`).
    pub prefetched_manifest_signer_roster: Option<Vec<DeviceRosterStatement>>,
    /// Staged in-memory `IdentityPinStore` updates (committed in Phase 3).
    pub staged_identity_pins: IdentityPinsSnapshot,
    /// Next `WorkspaceSecurityPinV2` state to persist in Phase 3.
    pub workspace_pin_update: Option<WorkspaceSecurityPinV2>,
    /// Phase-3 client-side enforcement: when `true`, fail closed on uncommitted manifest reads.
    pub require_blob_commitments: bool,
}

impl PrefetchedWorkspaceEpoch {
    /// Sets whether Phase 2 manifest verification must fail closed on uncommitted reads (`[H-6]`).
    #[must_use]
    pub const fn with_require_blob_commitments(mut self, require_blob_commitments: bool) -> Self {
        self.require_blob_commitments = require_blob_commitments;
        self
    }
}

/// Non-secret pin updates emitted by Phase 2 for Phase 3 atomic disk persistence.
#[derive(Debug, Clone)]
pub struct VerifiedEpochPinUpdates {
    /// Staged `IdentityPinStore` updates (`is_dirty()` indicates whether disk write is needed).
    pub staged_identity_pins: IdentityPinsSnapshot,
    /// Verified `WorkspaceSecurityPinV2` state to persist (if workspace is in signed mode).
    pub workspace_pin_update: Option<WorkspaceSecurityPinV2>,
    /// Current opaque manifest blob identifier observed.
    pub manifest_blob_id: String,
}

/// Output of Phase 2 ([`verify_and_unwrap_prefetched_epoch`]) holding verified swap-pinned
/// `WKEK` handles and optional decrypted [`WorkspaceManifest`] handle.
///
/// Callers MUST call [`Self::purge_secrets`] before any subsequent `.await` point when zero-await
/// WKEK hygiene is required (e.g. `veil-desktop` and `rotate-wkek`).
pub struct VerifiedUnlockedWorkspaceEpoch {
    /// Unwrapped 256-bit `WKEK(wk_version)` registered in caller's `op_registry`.
    pub wkek_buf_handle: SharedSecretHandle<SecretBuffer>,
    /// AEAD [`PayloadKey`] copy of `WKEK(wk_version)` registered in caller's `op_registry`.
    pub wkek_key_handle: SharedSecretHandle<PayloadKey>,
    /// Decrypted [`WorkspaceManifest`] handle (present whenever encrypted manifest bytes were provided).
    pub manifest_handle: Option<SharedSecretHandle<WorkspaceManifest>>,
    /// Authenticated manifest payload cipher suite.
    pub manifest_cipher: CipherSuite,
    /// Verified workspace key version (`retrieved.current_key_version`).
    pub wk_version: u32,
    /// Opaque encrypted manifest blob identifier.
    pub manifest_blob_id: String,
    /// Optimistic-concurrency version token of the downloaded manifest blob.
    pub manifest_version_token: Option<VersionToken>,
    /// `true` when the workspace is protected by signed authority/commitments.
    pub signed_mode: bool,
    /// Verified `WorkspaceAuthorityStatement[1..=N]` chain (empty in legacy unsigned mode).
    pub verified_authority_chain: Vec<WorkspaceAuthorityStatement>,
    /// Canonical 32-byte hashes corresponding 1:1 with `verified_authority_chain`.
    pub verified_authority_hashes: Vec<[u8; 32]>,
    /// Verified head `WkekEpochCommitment` (if present).
    pub head_commitment: Option<WkekEpochCommitment>,
    /// Canonical 32-byte hash of `head_commitment`.
    pub head_commitment_hash: Option<[u8; 32]>,
    /// Path B stale revoked-signer warning metadata (if applicable).
    pub stale_revoked_signer_warning: Option<StaleRevokedSignerWarning>,
    /// Verified pin updates ready for Phase 3 ([`persist_verified_epoch_pins`]).
    pub pin_updates: VerifiedEpochPinUpdates,
}

impl VerifiedUnlockedWorkspaceEpoch {
    /// Immediately purges all swap-pinned secret handles held by this unlocked epoch and scrubs
    /// the active stack frame.
    pub fn purge_secrets(&self) {
        if let Some(ref mh) = self.manifest_handle {
            mh.purge_now();
        }
        self.wkek_key_handle.purge_now();
        self.wkek_buf_handle.purge_now();
        scrub_stack_frame();
    }

    /// Returns the latest verified `WorkspaceAuthorityStatement` if present.
    #[must_use]
    pub fn latest_authority(&self) -> Option<&WorkspaceAuthorityStatement> {
        self.verified_authority_chain.last()
    }

    /// Looks up a member's verified 32-byte `RPK_u` from the latest verified authority statement.
    pub fn authority_member_root_pk(
        &self,
        user_id: &str,
    ) -> Result<Option<Ed25519VerifyingKey>, CliError> {
        let Some(latest) = self.verified_authority_chain.last() else {
            return Ok(None);
        };
        let Some(member) = latest.members.iter().find(|m| m.user_id == user_id) else {
            return Ok(None);
        };
        Ok(Some(member.verifying_key()?))
    }
}

impl fmt::Debug for VerifiedUnlockedWorkspaceEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedUnlockedWorkspaceEpoch")
            .field("wkek_buf_handle", &"[REDACTED]")
            .field("wkek_key_handle", &"[REDACTED]")
            .field(
                "manifest_handle",
                &self.manifest_handle.as_ref().map(|_| "[REDACTED]"),
            )
            .field("manifest_cipher", &self.manifest_cipher)
            .field("wk_version", &self.wk_version)
            .field("manifest_blob_id", &self.manifest_blob_id)
            .field("signed_mode", &self.signed_mode)
            .field(
                "authority_seq",
                &self
                    .verified_authority_chain
                    .last()
                    .map(|s| s.authority_seq),
            )
            .field(
                "stale_revoked_signer_warning",
                &self.stale_revoked_signer_warning,
            )
            .finish_non_exhaustive()
    }
}

/// Verified authority chain bundle returned by [`fetch_and_verify_workspace_authority`].
#[derive(Debug, Clone)]
pub struct VerifiedWorkspaceAuthorityChain {
    /// Verified contiguous statements `[1..=latest_authority_seq]` (empty iff legacy unsigned).
    pub statements: Vec<WorkspaceAuthorityStatement>,
    /// Canonical 32-byte hashes corresponding 1:1 with `statements`.
    pub hashes: Vec<[u8; 32]>,
    /// Immutable `genesis_wk_version` (present iff `!statements.is_empty()`).
    pub genesis_wk_version: Option<u32>,
}

impl VerifiedWorkspaceAuthorityChain {
    /// Returns the latest verified `WorkspaceAuthorityStatement`, if any.
    #[must_use]
    pub fn latest(&self) -> Option<&WorkspaceAuthorityStatement> {
        self.statements.last()
    }

    /// Returns the hash of the latest verified statement, if any.
    #[must_use]
    pub fn latest_hash(&self) -> Option<[u8; 32]> {
        self.hashes.last().copied()
    }

    /// Looks up a member's verified `Ed25519VerifyingKey` in the latest statement.
    pub fn member_root_pk(&self, user_id: &str) -> Result<Option<Ed25519VerifyingKey>, CliError> {
        let Some(latest) = self.latest() else {
            return Ok(None);
        };
        let Some(member) = latest.members.iter().find(|m| m.user_id == user_id) else {
            return Ok(None);
        };
        Ok(Some(member.verifying_key()?))
    }
}

/// Fetches and strictly verifies a workspace's full `WorkspaceAuthorityStatement[1..=N]` chain
/// against local `WorkspaceStateStore` v2 pins (enforcing anti-stripping, genesis immutability,
/// `#179` RBAC transitions, strict Ed25519 signatures, and no history rewrite).
#[allow(clippy::too_many_lines)]
pub async fn fetch_and_verify_workspace_authority(
    api: &VeilApiClient,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    local_ws: Option<&LocalWorkspaceStateV2>,
) -> Result<VerifiedWorkspaceAuthorityChain, VerificationGateError> {
    let authority_resp = api
        .get_workspace_authority(&session.access_token, workspace_id, None)
        .await?;

    if authority_resp.workspace_id != workspace_id.as_str() {
        return Err(VerificationGateError::Security {
            code: CODE_WORKSPACE_AUTHORITY_INVALID,
            message: format!(
                "server returned authority chain for mismatched workspace `{}` (expected `{workspace_id}`)",
                authority_resp.workspace_id
            ),
        });
    }

    let local_pin = local_ws.map(|s| &s.security_pin);
    let local_has_any_pin = local_pin.is_some_and(WorkspaceSecurityPinV2::has_any_signed_pin);
    let server_has_authority =
        authority_resp.latest_authority_seq >= 1 || !authority_resp.statements.is_empty();

    if !server_has_authority {
        if local_has_any_pin {
            return Err(VerificationGateError::Security {
                code: CODE_WORKSPACE_AUTHORITY_INVALID,
                message: format!(
                    "server stripped WorkspaceAuthorityStatement chain for locally pinned workspace `{workspace_id}`"
                ),
            });
        }
        return Ok(VerifiedWorkspaceAuthorityChain {
            statements: Vec::new(),
            hashes: Vec::new(),
            genesis_wk_version: None,
        });
    }

    if authority_resp.statements.is_empty()
        || authority_resp.statements.len() as u64 != authority_resp.latest_authority_seq
    {
        return Err(VerificationGateError::Security {
            code: CODE_WORKSPACE_AUTHORITY_INVALID,
            message: format!(
                "server returned incomplete authority chain for `{workspace_id}`: latest_authority_seq={}, statements={}",
                authority_resp.latest_authority_seq,
                authority_resp.statements.len()
            ),
        });
    }

    let mut statements = Vec::with_capacity(authority_resp.statements.len());
    let mut hashes = Vec::with_capacity(authority_resp.statements.len());
    for dto in &authority_resp.statements {
        let stmt = dto
            .to_statement()
            .map_err(|err| VerificationGateError::Security {
                code: CODE_WORKSPACE_AUTHORITY_INVALID,
                message: err.to_string(),
            })?;
        if stmt.workspace_id != workspace_id.as_str() {
            return Err(VerificationGateError::Security {
                code: CODE_WORKSPACE_AUTHORITY_INVALID,
                message: format!(
                    "authority statement seq {} targets workspace `{}` instead of `{workspace_id}`",
                    stmt.authority_seq, stmt.workspace_id
                ),
            });
        }
        let h = hash_workspace_authority_statement(&stmt).map_err(|err| {
            VerificationGateError::Security {
                code: CODE_WORKSPACE_AUTHORITY_INVALID,
                message: format!("failed to hash authority statement: {err}"),
            }
        })?;
        statements.push(stmt);
        hashes.push(h);
    }

    verify_workspace_authority_chain(&statements).map_err(|err| {
        VerificationGateError::Security {
            code: CODE_WORKSPACE_AUTHORITY_INVALID,
            message: format!("workspace authority chain verification failed: {err}"),
        }
    })?;

    let genesis_wk_version = statements[0].genesis_wk_version;
    if let Some(resp_gen_wk) = authority_resp.genesis_wk_version
        && resp_gen_wk != genesis_wk_version
    {
        return Err(VerificationGateError::Security {
            code: CODE_WORKSPACE_AUTHORITY_INVALID,
            message: format!(
                "server response genesis_wk_version {resp_gen_wk} disagrees with signed genesis statement ({genesis_wk_version})"
            ),
        });
    }

    // Check against local WorkspaceStateStore v2 authority pins.
    if let Some(pin) = local_pin {
        if let Some(ref pinned_genesis_hex) = pin.authority_genesis_hash_hex {
            let pinned_genesis = decode_hex_32_gate(
                pinned_genesis_hex,
                CODE_WORKSPACE_AUTHORITY_INVALID,
                "local authority_genesis_hash_hex",
            )?;
            if !constant_time_eq_digest(&hashes[0], &pinned_genesis) {
                return Err(VerificationGateError::Security {
                    code: CODE_WORKSPACE_AUTHORITY_INVALID,
                    message: format!(
                        "workspace `{workspace_id}` authority genesis hash conflicts with local pin"
                    ),
                });
            }
        }
        if let Some(pinned_gen_wk) = pin.genesis_wk_version
            && pinned_gen_wk != genesis_wk_version
        {
            return Err(VerificationGateError::Security {
                code: CODE_WORKSPACE_AUTHORITY_INVALID,
                message: format!(
                    "workspace `{workspace_id}` genesis_wk_version changed from pinned {pinned_gen_wk} to {genesis_wk_version}"
                ),
            });
        }
        if let Some(pinned_seq) = pin.last_authority_seq {
            let latest_seq = statements.len() as u64;
            if latest_seq < pinned_seq {
                return Err(VerificationGateError::Security {
                    code: CODE_WORKSPACE_AUTHORITY_INVALID,
                    message: format!(
                        "workspace `{workspace_id}` authority rollback detected: pinned seq {pinned_seq}, server returned {latest_seq}"
                    ),
                });
            }
            if pinned_seq >= 1
                && let Some(ref pinned_hash_hex) = pin.last_authority_statement_hash_hex
            {
                let pinned_hash = decode_hex_32_gate(
                    pinned_hash_hex,
                    CODE_WORKSPACE_AUTHORITY_INVALID,
                    "local last_authority_statement_hash_hex",
                )?;
                let idx = usize::try_from(pinned_seq - 1).map_err(|_| {
                    VerificationGateError::Security {
                        code: CODE_WORKSPACE_AUTHORITY_INVALID,
                        message: "pinned authority_seq index overflow".to_owned(),
                    }
                })?;
                if !constant_time_eq_digest(&hashes[idx], &pinned_hash) {
                    return Err(VerificationGateError::Security {
                        code: CODE_WORKSPACE_AUTHORITY_INVALID,
                        message: format!(
                            "workspace `{workspace_id}` authority history rewrite / equivocation detected at seq {pinned_seq}"
                        ),
                    });
                }
            }
        }
    }

    Ok(VerifiedWorkspaceAuthorityChain {
        statements,
        hashes,
        genesis_wk_version: Some(genesis_wk_version),
    })
}

/// Reconciles an earlier pre-Phase-1 [`VerifiedWorkspaceAuthorityChain`] with the freshly verified
/// authority chain returned by Phase 1 ([`prefetch_and_verify_workspace_epoch_metadata`]).
///
/// Fails closed with [`ERR_WORKSPACE_AUTHORITY_INVALID`] on any rollback, hash-length mismatch,
/// `genesis_wk_version` divergence, or history equivocation between the two `GET /authority`
/// fetches, and returns the freshest verified chain so all subsequent authority signing,
/// recipient enumeration, and `WkekEpochCommitment` bindings use a single consistent view.
pub fn reconcile_verified_authority_with_prefetched(
    prev: &VerifiedWorkspaceAuthorityChain,
    prefetched: &PrefetchedWorkspaceEpoch,
) -> Result<VerifiedWorkspaceAuthorityChain, CliError> {
    if prev.statements.len() != prev.hashes.len()
        || prefetched.verified_authority_chain.len() != prefetched.verified_authority_hashes.len()
    {
        return Err(CliError::security_code(
            ERR_WORKSPACE_AUTHORITY_INVALID,
            "workspace authority hash vector length mismatch between fetches",
        ));
    }
    if prefetched.verified_authority_chain.len() < prev.statements.len() {
        return Err(CliError::security_code(
            ERR_WORKSPACE_AUTHORITY_INVALID,
            "workspace authority rolled back between fetches",
        ));
    }
    if !prev.statements.is_empty() {
        if prev.genesis_wk_version != prefetched.genesis_wk_version {
            return Err(CliError::security_code(
                ERR_WORKSPACE_AUTHORITY_INVALID,
                "workspace authority genesis_wk_version diverged between fetches",
            ));
        }
        let last_prev_idx = prev.statements.len() - 1;
        if !constant_time_eq_digest(&prefetched.verified_authority_hashes[0], &prev.hashes[0])
            || !constant_time_eq_digest(
                &prefetched.verified_authority_hashes[last_prev_idx],
                &prev.hashes[last_prev_idx],
            )
        {
            return Err(CliError::security_code(
                ERR_WORKSPACE_AUTHORITY_INVALID,
                "workspace authority equivocated between fetches",
            ));
        }
    }
    Ok(VerifiedWorkspaceAuthorityChain {
        statements: prefetched.verified_authority_chain.clone(),
        hashes: prefetched.verified_authority_hashes.clone(),
        genesis_wk_version: prefetched.genesis_wk_version,
    })
}

fn validate_wkek_epoch_status<'a>(
    workspace_id: &WorkspaceId,
    raw: Option<&'a str>,
) -> Result<&'a str, VerificationGateError> {
    let status = raw.unwrap_or(WKEK_EPOCH_STATUS_ACTIVE);
    if matches!(status, WKEK_EPOCH_STATUS_ACTIVE | WKEK_EPOCH_STATUS_STALE) {
        Ok(status)
    } else {
        Err(VerificationGateError::Security {
            code: CODE_WKEK_COMMITMENT_INVALID,
            message: format!(
                "workspace `{workspace_id}` returned unrecognized wkek_epoch_status `{status}` (expected `{WKEK_EPOCH_STATUS_ACTIVE}` or `{WKEK_EPOCH_STATUS_STALE}`)"
            ),
        })
    }
}

/// **Phase 1 (Async, ZERO plaintext `WKEK` in RAM):**
/// Fetches and verifies the workspace authority chain, bounded `WkekEpochCommitment` chain,
/// signer historical/latest device rosters, Path A/B signer liveness, server-independent PQ
/// posture, and (when `backend` is supplied) downloads the encrypted manifest blob bytes.
#[allow(clippy::too_many_arguments)]
pub async fn prefetch_and_verify_workspace_epoch_metadata(
    api: &VeilApiClient,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    retrieved: KeyEnvelopeAccessResponseDto,
    local_ws: Option<&LocalWorkspaceStateV2>,
    identity_pins: IdentityPinsSnapshot,
    backend: Option<&dyn StorageBackend>,
    mode: EpochVerificationMode,
    now: DateTime<Utc>,
) -> Result<PrefetchedWorkspaceEpoch, VerificationGateError> {
    Box::pin(prefetch_and_verify_workspace_epoch_metadata_inner(
        api,
        session,
        workspace_id,
        retrieved,
        local_ws,
        identity_pins,
        backend,
        mode,
        now,
    ))
    .await
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn prefetch_and_verify_workspace_epoch_metadata_inner(
    api: &VeilApiClient,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    retrieved: KeyEnvelopeAccessResponseDto,
    local_ws: Option<&LocalWorkspaceStateV2>,
    mut identity_pins: IdentityPinsSnapshot,
    backend: Option<&dyn StorageBackend>,
    mode: EpochVerificationMode,
    now: DateTime<Utc>,
) -> Result<PrefetchedWorkspaceEpoch, VerificationGateError> {
    let epoch_status =
        validate_wkek_epoch_status(workspace_id, retrieved.wkek_epoch_status.as_deref())?;

    // Step 1: Fetch & verify full WorkspaceAuthorityStatement[1..=N] chain + anti-stripping.
    let authority =
        fetch_and_verify_workspace_authority(api, session, workspace_id, local_ws).await?;
    let server_has_authority = !authority.statements.is_empty();
    let local_pin = local_ws.map(|s| &s.security_pin);
    let local_has_commitment_pin =
        local_pin.is_some_and(WorkspaceSecurityPinV2::has_commitment_pin);

    // Resolve head commitment DTO (embedded in KeyEnvelopeAccessResponseDto or via GET fallback).
    let head_commitment_dto = if let Some(ref embedded) = retrieved.wkek_commitment {
        Some(embedded.clone())
    } else if server_has_authority || local_has_commitment_pin {
        match api
            .get_wkek_commitment(
                &session.access_token,
                workspace_id,
                Some(retrieved.current_key_version),
            )
            .await
        {
            Ok(dto) => Some(dto),
            Err(CliError::Server { status: 404, .. }) => None,
            Err(err) => return Err(VerificationGateError::Cli(err)),
        }
    } else {
        None
    };

    let local_manifest_pin = local_pin.and_then(|p| p.manifest_commitment_pin()).cloned();

    // Rolling-compatibility & anti-stripping decision matrix (§3.1).
    if !server_has_authority {
        if head_commitment_dto.is_some() {
            return Err(VerificationGateError::Security {
                code: CODE_WORKSPACE_AUTHORITY_INVALID,
                message: format!(
                    "server returned orphaned WkekEpochCommitment without WorkspaceAuthorityStatement for `{workspace_id}`"
                ),
            });
        }
        if retrieved.has_any_blob_commitment_field() {
            return Err(VerificationGateError::Security {
                code: ERR_BLOB_ROLLBACK_DETECTED,
                message: format!(
                    "server returned orphaned BlobFreshnessCommitment without WorkspaceAuthorityStatement for `{workspace_id}`"
                ),
            });
        }
        // Legacy unsigned workspace (rolling compatibility).
        let (manifest_bytes, manifest_version_token, manifest_actual_blob_id) =
            download_manifest_if_backend(backend, workspace_id, &retrieved.current_blob_id).await?;
        return Ok(PrefetchedWorkspaceEpoch {
            workspace_id: workspace_id.clone(),
            mode,
            retrieved,
            signed_mode: false,
            verified_authority_chain: Vec::new(),
            verified_authority_hashes: Vec::new(),
            genesis_wk_version: None,
            head_commitment: None,
            head_commitment_hash: None,
            genesis_commitment_hash: None,
            local_highest_wk_version: local_pin.and_then(|p| p.highest_wk_version),
            pinned_baseline_commitment: None,
            offline_pinned_baseline: local_pin
                .and_then(OfflineBaselineCommitmentPin::from_security_pin),
            stale_revoked_signer_warning: None,
            manifest_bytes,
            manifest_actual_blob_id,
            manifest_version_token,
            local_manifest_pin,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: identity_pins,
            workspace_pin_update: None,
            require_blob_commitments: false,
        });
    }

    // Step 2 (Signed Workspace Path A): ActiveWrite / ActiveManifestShare fast-fail on stale WKEK epoch
    // (zero WKEK unwrap, zero blob uploads, zero POSTs).
    if mode.is_active_path() && epoch_status != WKEK_EPOCH_STATUS_ACTIVE {
        return Err(VerificationGateError::Security {
            code: CODE_WKEK_COMMITMENT_INVALID,
            message: format!(
                "workspace `{workspace_id}` WKEK epoch is `{epoch_status}`; active writes and manifest sharing are blocked until an Owner or Admin runs `veil workspace rotate-wkek`"
            ),
        });
    }

    let genesis_wk_version =
        authority
            .genesis_wk_version
            .ok_or_else(|| VerificationGateError::Security {
                code: CODE_WORKSPACE_AUTHORITY_INVALID,
                message: "verified authority chain missing genesis_wk_version".to_owned(),
            })?;

    // Pin all current authority members' RPK_u into staged IdentityPinStore snapshot
    // (WorkspaceAuthority takes precedence over blind TOFU!).
    if let Some(latest_auth) = authority.latest() {
        for member in &latest_auth.members {
            let member_uid =
                UserId::new(&member.user_id).map_err(|err| VerificationGateError::Security {
                    code: CODE_WORKSPACE_AUTHORITY_INVALID,
                    message: format!("authority member user_id invalid: {err}"),
                })?;
            let member_vk =
                member
                    .verifying_key()
                    .map_err(|err| VerificationGateError::Security {
                        code: CODE_WORKSPACE_AUTHORITY_INVALID,
                        message: format!("authority member root_pk invalid: {err}"),
                    })?;
            identity_pins
                .pin_from_workspace_authority(
                    api.base_url(),
                    &member_uid,
                    SigningAlgorithm::Ed25519,
                    &member_vk,
                    now,
                )
                .map_err(map_cli_to_gate_error)?;
        }
    }

    // Handle missing commitment when signed authority exists.
    let Some(head_dto) = head_commitment_dto else {
        if local_has_commitment_pin || retrieved.current_key_version >= genesis_wk_version {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "missing mandatory WkekEpochCommitment for workspace `{workspace_id}` at wk_version {} (genesis_wk_version={genesis_wk_version})",
                    retrieved.current_key_version
                ),
            });
        }
        // Pre-ADR-005 migration window (`v < genesis_wk_version` and no commitment pinned yet):
        // ActiveWrite / ActiveManifestShare fail closed; ReadOnlyUnwrap / RotateWkekRecovery
        // permitted so Owner can rotate-wkek to mint `genesis_wk_version`!
        if mode.is_active_path() {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "workspace `{workspace_id}` is in pre-commitment migration window (wk_version {} < genesis_wk_version {genesis_wk_version}); run `veil workspace rotate-wkek` before writing",
                    retrieved.current_key_version
                ),
            });
        }
        let (manifest_bytes, manifest_version_token, manifest_actual_blob_id) =
            download_manifest_if_backend(backend, workspace_id, &retrieved.current_blob_id).await?;
        let prefetched_manifest_signer_roster =
            prefetch_manifest_blob_signer_roster(api, session, workspace_id, &retrieved, None)
                .await?;
        let mut next_pin = local_pin.cloned().unwrap_or_default();
        update_authority_pin_fields(&mut next_pin, &authority);
        return Ok(PrefetchedWorkspaceEpoch {
            workspace_id: workspace_id.clone(),
            mode,
            retrieved,
            signed_mode: true,
            verified_authority_chain: authority.statements,
            verified_authority_hashes: authority.hashes,
            genesis_wk_version: Some(genesis_wk_version),
            head_commitment: None,
            head_commitment_hash: None,
            genesis_commitment_hash: None,
            local_highest_wk_version: local_pin.and_then(|p| p.highest_wk_version),
            pinned_baseline_commitment: None,
            offline_pinned_baseline: local_pin
                .and_then(OfflineBaselineCommitmentPin::from_security_pin),
            stale_revoked_signer_warning: None,
            manifest_bytes,
            manifest_actual_blob_id,
            manifest_version_token,
            local_manifest_pin,
            prefetched_manifest_signer_roster,
            staged_identity_pins: identity_pins,
            workspace_pin_update: Some(next_pin),
            require_blob_commitments: false,
        });
    };

    // Step 3: Decode & pin-check head commitment + fetch contiguous commitment chain (bounded).
    let head_commitment = head_dto.to_commitment().map_err(map_cli_to_gate_error)?;
    if head_commitment.workspace_id != workspace_id.as_str() {
        return Err(VerificationGateError::Security {
            code: CODE_WKEK_COMMITMENT_INVALID,
            message: format!(
                "WkekEpochCommitment workspace_id `{}` does not match `{workspace_id}`",
                head_commitment.workspace_id
            ),
        });
    }
    if head_commitment.wk_version != retrieved.current_key_version {
        return Err(VerificationGateError::Security {
            code: CODE_WKEK_COMMITMENT_INVALID,
            message: format!(
                "WkekEpochCommitment wk_version {} does not match manifest current_key_version {}",
                head_commitment.wk_version, retrieved.current_key_version
            ),
        });
    }
    let head_hash =
        head_commitment
            .commitment_hash()
            .map_err(|err| VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!("failed to compute head commitment hash: {err}"),
            })?;

    let local_highest_wk = local_pin.and_then(|p| p.highest_wk_version);
    let local_last_comm_hash = local_pin
        .and_then(|p| p.last_wkek_commitment_hash_hex.as_deref())
        .map(|h| {
            decode_hex_32_gate(
                h,
                CODE_WKEK_COMMITMENT_INVALID,
                "local last_wkek_commitment_hash_hex",
            )
        })
        .transpose()?;
    let local_last_wkek_auth_seq = local_pin.and_then(|p| p.last_wkek_authority_seq);
    let local_genesis_comm_hash = local_pin
        .and_then(|p| p.genesis_commitment_hash_hex.as_deref())
        .map(|h| {
            decode_hex_32_gate(
                h,
                CODE_WKEK_COMMITMENT_INVALID,
                "local genesis_commitment_hash_hex",
            )
        })
        .transpose()?;

    if let Some(pin_wk) = local_highest_wk {
        if head_commitment.wk_version < pin_wk {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "workspace `{workspace_id}` WKEK epoch rollback detected: pinned wk_version {pin_wk}, server returned {}",
                    head_commitment.wk_version
                ),
            });
        }
        if head_commitment.wk_version == pin_wk
            && let Some(ref pin_hash) = local_last_comm_hash
            && !constant_time_eq_digest(&head_hash, pin_hash)
        {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "workspace `{workspace_id}` WKEK commitment equivocation at wk_version {pin_wk}"
                ),
            });
        }
        if head_commitment.wk_version > pin_wk
            && let Some(pin_auth_seq) = local_last_wkek_auth_seq
            && head_commitment.authority_seq < pin_auth_seq
        {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "workspace `{workspace_id}` WKEK commitment authority_seq regressed from {pin_auth_seq} to {}",
                    head_commitment.authority_seq
                ),
            });
        }
    }

    // Build contiguous commitment chain to verify (bounded by MAX_WKEK_COMMITMENT_CHAIN_HOPS).
    let (chain_to_verify, mut prev_pin_tuple, pinned_baseline_commitment) = if let (
        Some(pin_wk),
        Some(pin_hash),
    ) =
        (local_highest_wk, local_last_comm_hash)
    {
        if head_commitment.wk_version == pin_wk {
            let prev_tuple = if pin_wk == genesis_wk_version {
                None
            } else {
                // Already hash-matched against our local pin; verify head signature & authority
                // binding directly, anchored via its own prev_commitment_hash.
                Some((
                    pin_wk - 1,
                    head_commitment.prev_commitment_hash,
                    local_last_wkek_auth_seq
                        .unwrap_or(1)
                        .min(head_commitment.authority_seq),
                ))
            };
            (vec![head_commitment.clone()], prev_tuple, None)
        } else {
            let hops = usize::try_from(head_commitment.wk_version - pin_wk).unwrap_or(usize::MAX);
            if hops > MAX_WKEK_COMMITMENT_CHAIN_HOPS {
                return Err(VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "workspace `{workspace_id}` WKEK commitment chain gap ({hops} hops) exceeds maximum {MAX_WKEK_COMMITMENT_CHAIN_HOPS}"
                    ),
                });
            }
            // Fetch pinned baseline C[pin_wk] and verify its hash matches local pin!
            let baseline_dto = api
                .get_wkek_commitment(&session.access_token, workspace_id, Some(pin_wk))
                .await
                .map_err(|err| VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "failed to fetch pinned baseline WKEK commitment v{pin_wk}: {err}"
                    ),
                })?;
            let baseline = baseline_dto
                .to_commitment()
                .map_err(map_cli_to_gate_error)?;
            let baseline_hash =
                baseline
                    .commitment_hash()
                    .map_err(|err| VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: format!("failed to hash baseline commitment v{pin_wk}: {err}"),
                    })?;
            if !constant_time_eq_digest(&baseline_hash, &pin_hash) {
                return Err(VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "server WKEK commitment v{pin_wk} hash conflicts with locally pinned baseline"
                    ),
                });
            }

            let mut chain = Vec::with_capacity(hops);
            for ver in (pin_wk + 1)..head_commitment.wk_version {
                let dto = api
                        .get_wkek_commitment(&session.access_token, workspace_id, Some(ver))
                        .await
                        .map_err(|err| VerificationGateError::Security {
                            code: CODE_WKEK_COMMITMENT_INVALID,
                            message: format!(
                                "missing intermediate WKEK commitment v{ver} while walking chain to v{}: {err}",
                                head_commitment.wk_version
                            ),
                        })?;
                chain.push(dto.to_commitment().map_err(map_cli_to_gate_error)?);
            }
            chain.push(head_commitment.clone());
            let prev_auth_seq = local_last_wkek_auth_seq.unwrap_or(baseline.authority_seq);
            (
                chain,
                Some((pin_wk, pin_hash, prev_auth_seq)),
                Some(baseline),
            )
        }
    } else {
        // First signed commitment adoption: walk from `genesis_wk_version..=head.wk_version`.
        if head_commitment.wk_version < genesis_wk_version {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK commitment wk_version {} precedes genesis_wk_version {genesis_wk_version}",
                    head_commitment.wk_version
                ),
            });
        }
        let hops =
            usize::try_from(head_commitment.wk_version - genesis_wk_version).unwrap_or(usize::MAX);
        if hops > MAX_WKEK_COMMITMENT_CHAIN_HOPS {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "workspace `{workspace_id}` WKEK commitment chain length ({hops} hops) exceeds maximum {MAX_WKEK_COMMITMENT_CHAIN_HOPS}"
                ),
            });
        }
        let mut chain = Vec::with_capacity(hops + 1);
        for ver in genesis_wk_version..head_commitment.wk_version {
            let dto = api
                    .get_wkek_commitment(&session.access_token, workspace_id, Some(ver))
                    .await
                    .map_err(|err| VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: format!(
                            "missing intermediate WKEK commitment v{ver} from genesis v{genesis_wk_version}: {err}"
                        ),
                    })?;
            chain.push(dto.to_commitment().map_err(map_cli_to_gate_error)?);
        }
        chain.push(head_commitment.clone());
        (chain, None, None)
    };

    // Step 4: Verify signer authority, signer historical/latest device roster, Path A vs Path B,
    // and strict commitment transitions for every link in `chain_to_verify`.
    let mut signer_roster_cache: BTreeMap<String, Vec<DeviceRosterStatement>> = BTreeMap::new();
    let mut verified_genesis_comm_hash = local_genesis_comm_hash;
    let mut stale_revoked_signer_warning: Option<StaleRevokedSignerWarning> = None;

    for commitment in &chain_to_verify {
        if commitment.workspace_id != workspace_id.as_str() {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK commitment v{} targets mismatched workspace `{}`",
                    commitment.wk_version, commitment.workspace_id
                ),
            });
        }
        if commitment.authority_seq == 0
            || commitment.authority_seq > authority.statements.len() as u64
        {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK commitment v{} references out-of-range authority_seq {} (latest={})",
                    commitment.wk_version,
                    commitment.authority_seq,
                    authority.statements.len()
                ),
            });
        }
        let auth_idx = usize::try_from(commitment.authority_seq - 1).map_err(|_| {
            VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: "authority_seq index overflow".to_owned(),
            }
        })?;
        let auth_stmt = &authority.statements[auth_idx];
        let auth_hash = &authority.hashes[auth_idx];
        if !constant_time_eq_digest(&commitment.authority_statement_hash, auth_hash) {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK commitment v{} authority_statement_hash does not match verified WorkspaceAuthorityStatement[{}]",
                    commitment.wk_version, commitment.authority_seq
                ),
            });
        }

        let signer_member = auth_stmt
            .members
            .iter()
            .find(|m| m.user_id == commitment.signer_user_id)
            .ok_or_else(|| VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK commitment v{} signer `{}` is not a member in WorkspaceAuthorityStatement[{}]",
                    commitment.wk_version, commitment.signer_user_id, commitment.authority_seq
                ),
            })?;
        if !matches!(
            signer_member.role,
            WorkspaceAuthorityRole::Owner | WorkspaceAuthorityRole::Admin
        ) {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK commitment v{} signer `{}` held non-authoritative role `{}`",
                    commitment.wk_version, commitment.signer_user_id, signer_member.role
                ),
            });
        }
        let authority_pinned_rpk =
            signer_member
                .verifying_key()
                .map_err(|err| VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!("invalid signer member_root_pk: {err}"),
                })?;

        let signer_uid = UserId::new(&commitment.signer_user_id).map_err(|err| {
            VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!("invalid commitment signer_user_id: {err}"),
            }
        })?;
        let latest_auth_rpk = authority
            .member_root_pk(&commitment.signer_user_id)
            .map_err(map_cli_to_gate_error)?;
        let superseded_by_authority = match latest_auth_rpk.as_ref() {
            Some(latest_vk) => {
                !constant_time_eq_digest(authority_pinned_rpk.as_bytes(), latest_vk.as_bytes())
            }
            None => true,
        };
        let superseded_by_pin = match identity_pins
            .get_pin(api.base_url(), &signer_uid)
            .map_err(map_cli_to_gate_error)?
        {
            Some(pin) => {
                let pin_vk = pin.verifying_key().map_err(map_cli_to_gate_error)?;
                (pin.root_generation > 0 && pin.root_generation > commitment.signer_root_generation)
                    || !constant_time_eq_digest(pin_vk.as_bytes(), authority_pinned_rpk.as_bytes())
            }
            None => false,
        };

        let is_head = commitment.wk_version == head_commitment.wk_version;
        let signer_vk = if commitment.signer_roster_seq == 0
            && commitment.signer_device_id.is_none()
        {
            let is_revoked_now = superseded_by_authority || superseded_by_pin;
            if is_head && is_revoked_now {
                if epoch_status == WKEK_EPOCH_STATUS_ACTIVE {
                    return Err(VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: format!(
                            "active WKEK epoch v{} was signed by superseded or removed root key of `{}`; refusing to adopt or write to forged/superseded active epoch",
                            commitment.wk_version, commitment.signer_user_id
                        ),
                    });
                }
                stale_revoked_signer_warning = Some(StaleRevokedSignerWarning {
                    workspace_id: workspace_id.as_str().to_owned(),
                    wk_version: commitment.wk_version,
                    signer_user_id: commitment.signer_user_id.clone(),
                    signer_device_id: "root-key".to_owned(),
                    signer_root_generation: commitment.signer_root_generation,
                    signer_roster_seq: 0,
                    revoked_at: None,
                });
            }
            authority_pinned_rpk
        } else if commitment.signer_roster_seq >= 1
            && let Some(ref signer_dev_id) = commitment.signer_device_id
        {
            let all_signer_stmts = if let Some(cached) =
                signer_roster_cache.get(&commitment.signer_user_id)
            {
                cached
            } else {
                let hist_resp = api
                    .get_historical_signer_roster(
                        &session.access_token,
                        workspace_id,
                        &signer_uid,
                        None,
                        None,
                    )
                    .await
                    .map_err(|err| VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: format!(
                            "failed to fetch historical signer roster for `{signer_uid}`: {err}"
                        ),
                    })?;
                if hist_resp.workspace_id != workspace_id.as_str()
                    || hist_resp.user_id != signer_uid.as_str()
                {
                    return Err(VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: format!(
                            "historical signer roster response identity mismatch for `{signer_uid}`"
                        ),
                    });
                }
                let mut decoded = Vec::with_capacity(hist_resp.statements.len());
                for dto in &hist_resp.statements {
                    decoded.push(dto.to_statement().map_err(map_cli_to_gate_error)?);
                }
                signer_roster_cache.insert(commitment.signer_user_id.clone(), decoded);
                signer_roster_cache
                    .get(&commitment.signer_user_id)
                    .ok_or_else(|| VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: "internal signer roster cache error".to_owned(),
                    })?
            };

            let gen_stmts: Vec<DeviceRosterStatement> = all_signer_stmts
                .iter()
                .filter(|s| s.root_generation == commitment.signer_root_generation)
                .cloned()
                .collect();
            if gen_stmts.is_empty() {
                return Err(VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "historical signer `{}` has no roster statements for root_generation {}",
                        commitment.signer_user_id, commitment.signer_root_generation
                    ),
                });
            }
            verify_device_roster_chain(&gen_stmts).map_err(|err| {
                VerificationGateError::Security {
                    code: CODE_DEVICE_ROSTER_UNVERIFIED,
                    message: format!(
                        "historical signer `{}` device roster chain invalid: {err}",
                        commitment.signer_user_id
                    ),
                }
            })?;
            let gen_rpk =
                Ed25519VerifyingKey::try_from_slice(&gen_stmts[0].root_pk).map_err(|err| {
                    VerificationGateError::Security {
                        code: CODE_DEVICE_ROSTER_UNVERIFIED,
                        message: format!("invalid signer roster root_pk: {err}"),
                    }
                })?;
            if !constant_time_eq_digest(gen_rpk.as_bytes(), authority_pinned_rpk.as_bytes()) {
                return Err(VerificationGateError::Security {
                    code: CODE_IDENTITY_KEY_MISMATCH,
                    message: format!(
                        "signer `{}` roster root_pk conflicts with WorkspaceAuthorityStatement[{}].member_root_pk",
                        commitment.signer_user_id, commitment.authority_seq
                    ),
                });
            }

            // Cross-check / stage latest generation against IdentityPinStore when this generation
            // is the signer's latest non-superseded generation (preserving rollback/equivocation/PQ-floor checks).
            let max_gen = all_signer_stmts
                .iter()
                .map(|s| s.root_generation)
                .max()
                .unwrap_or(commitment.signer_root_generation);
            let higher_gen_exists = max_gen > commitment.signer_root_generation;

            if !higher_gen_exists && !superseded_by_authority && !superseded_by_pin {
                let anchor_for_pin = latest_auth_rpk.as_ref().unwrap_or(&authority_pinned_rpk);
                if constant_time_eq_digest(gen_rpk.as_bytes(), anchor_for_pin.as_bytes()) {
                    identity_pins
                        .verify_and_update_roster_chain(
                            api.base_url(),
                            &signer_uid,
                            &gen_stmts,
                            Some(anchor_for_pin),
                            now,
                        )
                        .map_err(map_cli_to_gate_error)?;
                }
            }

            if commitment.signer_roster_seq > gen_stmts.len() as u64 {
                return Err(VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "WKEK commitment v{} references signer_roster_seq {} exceeding signer's verified chain len {}",
                        commitment.wk_version,
                        commitment.signer_roster_seq,
                        gen_stmts.len()
                    ),
                });
            }
            let signing_stmt_idx =
                usize::try_from(commitment.signer_roster_seq - 1).map_err(|_| {
                    VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: "signer_roster_seq index overflow".to_owned(),
                    }
                })?;
            let stmt_at_signing = &gen_stmts[signing_stmt_idx];
            let entry_at_signing = stmt_at_signing
                .entries
                .iter()
                .find(|e| e.device_id == *signer_dev_id)
                .ok_or_else(|| VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "WKEK commitment v{} signer device `{signer_dev_id}` not found in roster seq {}",
                        commitment.wk_version, commitment.signer_roster_seq
                    ),
                })?;
            if entry_at_signing.status != RosterDeviceStatus::Active {
                return Err(VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "WKEK commitment v{} signer device `{signer_dev_id}` was not Active at signer_roster_seq {}",
                        commitment.wk_version, commitment.signer_roster_seq
                    ),
                });
            }
            let dev_vk = entry_at_signing.device_verifying_key().map_err(|err| {
                VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!("invalid signer device DPK_d: {err}"),
                }
            })?;

            // Determine whether signer device (or its root generation / authority identity) is
            // still Active in the latest verified roster, authority chain, and local pins.
            let latest_stmt_in_gen = &gen_stmts[gen_stmts.len() - 1];
            let latest_entry = latest_stmt_in_gen
                .entries
                .iter()
                .find(|e| e.device_id == *signer_dev_id);
            let is_revoked_now = higher_gen_exists
                || superseded_by_authority
                || superseded_by_pin
                || latest_entry.is_none_or(|e| e.status != RosterDeviceStatus::Active);

            if is_head && is_revoked_now {
                if epoch_status == WKEK_EPOCH_STATUS_ACTIVE {
                    // PATH A STRICT REJECTION: A revoked or superseded-generation signer can NEVER authorize an active epoch!
                    return Err(VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: format!(
                            "active WKEK epoch v{} was signed by revoked or superseded device `{signer_dev_id}` of `{}`; refusing to adopt or write to forged/revoked active epoch",
                            commitment.wk_version, commitment.signer_user_id
                        ),
                    });
                }
                // PATH B (Stale Epoch): Record revoked-signer warning & sanity-log timestamps.
                let revoked_at = latest_entry.and_then(|e| e.revoked_at);
                if let Some(le) = latest_entry
                    && (commitment.issued_at < le.enrolled_at
                        || le.revoked_at.is_some_and(|r| commitment.issued_at >= r))
                {
                    tracing::warn!(
                        workspace_id = %workspace_id,
                        wk_version = commitment.wk_version,
                        signer_user_id = %commitment.signer_user_id,
                        signer_device_id = %signer_dev_id,
                        issued_at = commitment.issued_at,
                        enrolled_at = le.enrolled_at,
                        revoked_at = ?le.revoked_at,
                        "stale WKEK commitment issued_at outside signer device enrollment/revocation window"
                    );
                }
                stale_revoked_signer_warning = Some(StaleRevokedSignerWarning {
                    workspace_id: workspace_id.as_str().to_owned(),
                    wk_version: commitment.wk_version,
                    signer_user_id: commitment.signer_user_id.clone(),
                    signer_device_id: signer_dev_id.clone(),
                    signer_root_generation: commitment.signer_root_generation,
                    signer_roster_seq: commitment.signer_roster_seq,
                    revoked_at,
                });
            }

            dev_vk
        } else {
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK commitment v{} has inconsistent signer_roster_seq / signer_device_id",
                    commitment.wk_version
                ),
            });
        };

        let verified_hash = verify_wkek_epoch_commitment_against_prev_pin(
            genesis_wk_version,
            prev_pin_tuple,
            commitment,
            &signer_vk,
        )
        .map_err(|err| VerificationGateError::Security {
            code: CODE_WKEK_COMMITMENT_INVALID,
            message: format!(
                "WKEK epoch commitment v{} signature/chain verification failed: {err}",
                commitment.wk_version
            ),
        })?;

        if commitment.wk_version == genesis_wk_version {
            if let Some(ref pinned_gen) = verified_genesis_comm_hash
                && !constant_time_eq_digest(&verified_hash, pinned_gen)
            {
                return Err(VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "workspace `{workspace_id}` genesis WKEK commitment hash conflicts with local pin"
                    ),
                });
            }
            verified_genesis_comm_hash = Some(verified_hash);
        }

        prev_pin_tuple = Some((
            commitment.wk_version,
            verified_hash,
            commitment.authority_seq,
        ));
    }

    // Step 4b (ADR-005 §3.2.3): Reject a compromised server lying `wkek_epoch_status = "active"`
    // when any member present in any signed `WorkspaceAuthorityStatement[head.authority_seq..=latest]`
    // was subsequently removed OR had their `member_root_pk` replaced (break-glass root reset).
    // Pure member additions (`add-member`) and same-member role changes keep all prior
    // `(user_id, member_root_pk)` intact and remain unaffected.
    if epoch_status == WKEK_EPOCH_STATUS_ACTIVE
        && let Some(latest_auth) = authority.latest()
    {
        let head_auth_start = usize::try_from(head_commitment.authority_seq.saturating_sub(1))
            .map_err(|_| VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: "head commitment authority_seq index overflow".to_owned(),
            })?;
        let mut latest_members: BTreeMap<&str, Ed25519VerifyingKey> = BTreeMap::new();
        for m in &latest_auth.members {
            let vk = m
                .verifying_key()
                .map_err(|err| VerificationGateError::Security {
                    code: CODE_WORKSPACE_AUTHORITY_INVALID,
                    message: format!("invalid latest authority member_root_pk: {err}"),
                })?;
            latest_members.insert(m.user_id.as_str(), vk);
        }
        for auth_stmt in &authority.statements[head_auth_start..] {
            for member in &auth_stmt.members {
                let member_vk =
                    member
                        .verifying_key()
                        .map_err(|err| VerificationGateError::Security {
                            code: CODE_WORKSPACE_AUTHORITY_INVALID,
                            message: format!("invalid historical authority member_root_pk: {err}"),
                        })?;
                match latest_members.get(member.user_id.as_str()) {
                    None => {
                        return Err(VerificationGateError::Security {
                            code: CODE_WKEK_COMMITMENT_INVALID,
                            message: format!(
                                "server reported active WKEK epoch after workspace member `{}` was removed in signed WorkspaceAuthorityStatement[{}]; rotate WKEK before writing",
                                member.user_id, latest_auth.authority_seq
                            ),
                        });
                    }
                    Some(latest_vk)
                        if !constant_time_eq_digest(member_vk.as_bytes(), latest_vk.as_bytes()) =>
                    {
                        return Err(VerificationGateError::Security {
                            code: CODE_WKEK_COMMITMENT_INVALID,
                            message: format!(
                                "server reported active WKEK epoch after workspace member `{}` was re-keyed in signed WorkspaceAuthorityStatement[{}]; rotate WKEK before writing",
                                member.user_id, latest_auth.authority_seq
                            ),
                        });
                    }
                    Some(_) => {}
                }
            }
        }
    }

    // Step 5: Server-independent strict-PQ wrap_posture check (ADR-005 §3.2.3 step 4).
    if mode.requires_pq() && head_commitment.wrap_posture != WkekWrapPosture::StrictPqHybrid {
        return Err(VerificationGateError::Security {
            code: CODE_PQ_HYBRID_KEM_REQUIRED,
            message: format!(
                "workspace `{workspace_id}` signed WKEK epoch v{} has wrap_posture `{}` (expected `strict_pq_hybrid`); run `veil workspace rotate-wkek --workspace-id {workspace_id} --require-pq`",
                head_commitment.wk_version, head_commitment.wrap_posture
            ),
        });
    }

    // Step 6: Download encrypted manifest blob bytes and prefetch manifest blob commitment
    // signer roster BEFORE unwrapping WKEK (still Phase 1; prefetched even when backend is None
    // so read-only callers like `workspace status` that attach `manifest_bytes` before Phase 2
    // get full zero-await commitment verification!).
    let (manifest_bytes, manifest_version_token, manifest_actual_blob_id) =
        download_manifest_if_backend(backend, workspace_id, &retrieved.current_blob_id).await?;
    if mode.requires_manifest_decrypt() && manifest_bytes.is_none() {
        return Err(VerificationGateError::Security {
            code: CODE_WKEK_COMMITMENT_INVALID,
            message: format!(
                "workspace `{workspace_id}` active-write pre-publish gate requires encrypted workspace manifest verification, but storage backend is unavailable"
            ),
        });
    }
    let prefetched_manifest_signer_roster = prefetch_manifest_blob_signer_roster(
        api,
        session,
        workspace_id,
        &retrieved,
        Some(&signer_roster_cache),
    )
    .await?;

    // Construct next WorkspaceSecurityPinV2 for Phase 3 persistence.
    let mut next_pin = local_pin.cloned().unwrap_or_default();
    update_authority_pin_fields(&mut next_pin, &authority);
    if let Some(gen_hash) = verified_genesis_comm_hash {
        next_pin.genesis_commitment_hash_hex = Some(hex::encode(gen_hash));
    }
    update_wkek_pin_fields(&mut next_pin, &head_commitment, &head_hash);

    Ok(PrefetchedWorkspaceEpoch {
        workspace_id: workspace_id.clone(),
        mode,
        retrieved,
        signed_mode: true,
        verified_authority_chain: authority.statements,
        verified_authority_hashes: authority.hashes,
        genesis_wk_version: Some(genesis_wk_version),
        head_commitment: Some(head_commitment),
        head_commitment_hash: Some(head_hash),
        genesis_commitment_hash: verified_genesis_comm_hash,
        local_highest_wk_version: local_highest_wk,
        pinned_baseline_commitment,
        offline_pinned_baseline: local_pin
            .and_then(OfflineBaselineCommitmentPin::from_security_pin),
        stale_revoked_signer_warning,
        manifest_bytes,
        manifest_actual_blob_id,
        manifest_version_token,
        local_manifest_pin,
        prefetched_manifest_signer_roster,
        staged_identity_pins: identity_pins,
        workspace_pin_update: Some(next_pin),
        require_blob_commitments: false,
    })
}

/// **Phase 2 (100% Synchronous, ZERO `.await`, ZERO disk I/O):**
/// Unwraps `WKEK(v)` into swap-pinned memory, verifies HKDF `wkek_key_commitment`, decrypts
/// `EncryptedWorkspaceManifest`, enforces Path B `key_chain` continuity back to
/// `local_highest_wk_version`, and enforces the Path B `rotate-wkek` revoked-signer operator
/// confirmation gate.
#[allow(clippy::too_many_lines)]
pub fn verify_and_unwrap_prefetched_epoch(
    prefetched: PrefetchedWorkspaceEpoch,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    op_registry: &PurgeRegistry,
    policy: MemoryLockPolicy,
) -> Result<VerifiedUnlockedWorkspaceEpoch, VerificationGateError> {
    let _ = validate_wkek_epoch_status(
        &prefetched.workspace_id,
        prefetched.retrieved.wkek_epoch_status.as_deref(),
    )?;
    let wk_version = prefetched.retrieved.current_key_version;
    let manifest_env = find_active_device_envelope(
        &prefetched.retrieved.envelopes,
        device_id.as_str(),
        wk_version,
    )?;

    // M-5: Reject classical WKEK envelopes whenever either `--require-pq` was requested OR the
    // verified `WkekEpochCommitment` declares `wrap_posture == StrictPqHybrid`.
    let commitment_requires_pq = prefetched
        .head_commitment
        .as_ref()
        .is_some_and(|c| c.wrap_posture == WkekWrapPosture::StrictPqHybrid);
    if (prefetched.mode.requires_pq() || commitment_requires_pq)
        && !envelope_is_pq_hybrid(manifest_env)?
    {
        return Err(VerificationGateError::Security {
            code: CODE_PQ_HYBRID_KEM_REQUIRED,
            message: format!(
                "workspace `{}` WKEK envelope v{wk_version} uses classical `{}` which is rejected under strict post-quantum posture",
                prefetched.workspace_id, manifest_env.wrap_algorithm
            ),
        });
    }

    let (wkek_buf, manifest_cipher) = keypair_handle.with_lock(|kp| {
        unwrap_workspace_key_from_server(
            manifest_env,
            kp,
            prefetched.workspace_id.as_str(),
            device_id.as_str(),
            wk_version,
            policy,
        )
    })?;

    let wkek_key = match wkek_buf
        .try_clone()
        .and_then(PayloadKey::from_secret_buffer)
    {
        Ok(k) => k,
        Err(err) => {
            drop(wkek_buf);
            scrub_stack_frame();
            return Err(VerificationGateError::Cli(CliError::from(err)));
        }
    };
    let wkek_buf_handle = op_registry.register_secret(wkek_buf);
    let wkek_key_handle = op_registry.register_secret(wkek_key);

    // Step 7a: Verify HKDF-SHA256 `wkek_key_commitment` + `payload_cipher_suite` inside `with_lock`.
    if let Some(ref head_comm) = prefetched.head_commitment {
        if head_comm.payload_cipher_suite != manifest_cipher {
            wkek_key_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK commitment payload_cipher_suite `{}` disagrees with envelope cipher `{}`",
                    head_comm.payload_cipher_suite, manifest_cipher
                ),
            });
        }
        let hkdf_res = wkek_buf_handle.with_lock(|wkek| head_comm.verify_wkek_key_commitment(wkek));
        if let Err(err) = hkdf_res {
            wkek_key_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "WKEK HKDF key confirmation failed for workspace `{}` v{wk_version}: {err}",
                    prefetched.workspace_id
                ),
            });
        }
    }

    // Step 7b: Verify ADR-005 §3.5.3 fetched-blob commitment STRICTLY BEFORE decrypting
    // `EncryptedWorkspaceManifest`, then verify opened `manifest.revision` immediately AFTER!
    // M-4: `ActiveWrite` MUST verify manifest decrypt when `signed_mode == true`.
    let mut workspace_pin_update = prefetched.workspace_pin_update;
    let manifest_handle = if let Some(ref raw_manifest_bytes) = prefetched.manifest_bytes {
        let manifest_res_id = match ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID) {
            Ok(id) => id,
            Err(err) => {
                wkek_key_handle.purge_now();
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(VerificationGateError::Cli(CliError::from(err)));
            }
        };
        let authority_view = if prefetched.verified_authority_chain.is_empty() {
            None
        } else {
            Some(VerifiedWorkspaceAuthorityChain {
                statements: prefetched.verified_authority_chain.clone(),
                hashes: prefetched.verified_authority_hashes.clone(),
                genesis_wk_version: prefetched.genesis_wk_version,
            })
        };
        let actual_blob_id = prefetched
            .manifest_actual_blob_id
            .as_deref()
            .unwrap_or(prefetched.retrieved.current_blob_id.as_str());
        let fetched_outcome = match verify_fetched_blob_commitment_sync(
            &prefetched.workspace_id,
            &manifest_res_id,
            raw_manifest_bytes,
            &prefetched.retrieved.current_blob_id,
            actual_blob_id,
            &prefetched.retrieved,
            prefetched.local_manifest_pin.as_ref(),
            prefetched.local_highest_wk_version,
            authority_view.as_ref(),
            prefetched.prefetched_manifest_signer_roster.as_deref(),
            prefetched.head_commitment.as_ref(),
            false,
            prefetched.require_blob_commitments,
        ) {
            Ok(outcome) => outcome,
            Err(err) => {
                wkek_key_handle.purge_now();
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(map_cli_to_gate_error(err));
            }
        };

        let crypto_ws_id = match prefetched.workspace_id.to_crypto_id() {
            Ok(id) => id,
            Err(err) => {
                wkek_key_handle.purge_now();
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(VerificationGateError::Cli(CliError::from(err)));
            }
        };
        let open_res = EncryptedWorkspaceManifest::from_bytes(raw_manifest_bytes).and_then(|enc| {
            wkek_key_handle
                .with_lock(|key| enc.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT))
        });
        match open_res {
            Ok(manifest) => {
                let opened_pin = match verify_opened_manifest_commitment_sync(
                    &prefetched.workspace_id,
                    manifest.revision,
                    fetched_outcome.expected_server_revision,
                    &fetched_outcome.blob_sha256_hex,
                    fetched_outcome.commitment_authority_seq,
                    Some(wk_version),
                    prefetched.local_manifest_pin.as_ref(),
                ) {
                    Ok(pin) => pin,
                    Err(err) => {
                        drop(manifest);
                        wkek_key_handle.purge_now();
                        wkek_buf_handle.purge_now();
                        scrub_stack_frame();
                        return Err(map_cli_to_gate_error(err));
                    }
                };
                let pin_target =
                    workspace_pin_update.get_or_insert_with(WorkspaceSecurityPinV2::default);
                if let Err(err) = pin_target
                    .record_resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID, opened_pin)
                {
                    drop(manifest);
                    wkek_key_handle.purge_now();
                    wkek_buf_handle.purge_now();
                    scrub_stack_frame();
                    return Err(map_cli_to_gate_error(err));
                }
                Some(op_registry.register_secret(manifest))
            }
            Err(err) => {
                wkek_key_handle.purge_now();
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                if prefetched.signed_mode {
                    return Err(VerificationGateError::Security {
                        code: CODE_WKEK_COMMITMENT_INVALID,
                        message: format!(
                            "failed to decrypt workspace manifest under verified WKEK v{wk_version}: {err}"
                        ),
                    });
                }
                return Err(VerificationGateError::Cli(CliError::from(err)));
            }
        }
    } else if prefetched.signed_mode && prefetched.mode.requires_manifest_decrypt() {
        wkek_key_handle.purge_now();
        wkek_buf_handle.purge_now();
        scrub_stack_frame();
        return Err(VerificationGateError::Security {
            code: CODE_WKEK_COMMITMENT_INVALID,
            message: format!(
                "workspace `{}` active-write pre-publish gate requires encrypted workspace manifest bytes before releasing WKEK",
                prefetched.workspace_id
            ),
        });
    } else {
        None
    };

    // Step 8: Path B `WorkspaceManifest.key_chain` continuity proof back to `local_highest_wk_version`
    // (ADR-005 §3.2.3 step 2(B)(2)) — ALWAYS enforced before honoring `confirm_revoked_signer`!
    if prefetched.stale_revoked_signer_warning.is_some()
        && let Some(local_wk) = prefetched.local_highest_wk_version
        && local_wk >= 1
        && wk_version > local_wk
    {
        let Some(ref mh) = manifest_handle else {
            wkek_key_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: format!(
                    "stale revoked-signer WKEK v{wk_version} requires encrypted manifest key_chain verification back to locally pinned v{local_wk}, but manifest storage is unavailable"
                ),
            });
        };

        let resolved_res = mh.with_lock(|manifest| {
            wkek_buf_handle.with_lock(|curr_wkek| {
                resolve_workspace_key_version(
                    curr_wkek,
                    wk_version,
                    local_wk,
                    prefetched.workspace_id.as_str(),
                    &manifest.key_chain,
                    policy,
                )
            })
        });
        let resolved_old_wkek = match resolved_res {
            Ok(buf) => buf,
            Err(err) => {
                mh.purge_now();
                wkek_key_handle.purge_now();
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(VerificationGateError::Security {
                    code: CODE_WKEK_COMMITMENT_INVALID,
                    message: format!(
                        "stale revoked-signer WKEK v{wk_version} failed manifest key_chain continuity proof back to locally pinned v{local_wk}: {err}"
                    ),
                });
            }
        };

        let baseline_verify_res: Result<(), CliError> = if let Some(ref baseline_comm) =
            prefetched.pinned_baseline_commitment
        {
            baseline_comm
                    .verify_wkek_key_commitment(&resolved_old_wkek)
                    .map_err(|err| {
                        CliError::security_code(
                            CODE_WKEK_COMMITMENT_INVALID,
                            format!(
                                "key_chain-resolved WKEK v{local_wk} failed pinned commitment key confirmation: {err}"
                            ),
                        )
                    })
        } else if let Some(ref offline_pin) = prefetched.offline_pinned_baseline {
            offline_pin.verify_wkek(prefetched.workspace_id.as_str(), &resolved_old_wkek)
        } else {
            Err(CliError::security_code(
                CODE_WKEK_COMMITMENT_INVALID,
                format!(
                    "missing locally pinned baseline commitment for v{local_wk}; cannot cryptographically verify stale key_chain continuity"
                ),
            ))
        };

        drop(resolved_old_wkek);
        scrub_stack_frame();

        if let Err(err) = baseline_verify_res {
            mh.purge_now();
            wkek_key_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            return Err(VerificationGateError::Security {
                code: CODE_WKEK_COMMITMENT_INVALID,
                message: err.to_string(),
            });
        }
    }

    // Step 9: Path B operator confirmation gate on `rotate-wkek` (ADR-005 §3.2.3 step 2(B)(3)).
    if let Some(ref warning) = prefetched.stale_revoked_signer_warning
        && matches!(
            prefetched.mode,
            EpochVerificationMode::RotateWkekRecovery {
                confirm_revoked_signer: false
            }
        )
    {
        if let Some(ref mh) = manifest_handle {
            mh.purge_now();
        }
        wkek_key_handle.purge_now();
        wkek_buf_handle.purge_now();
        scrub_stack_frame();
        let message = format!(
            "stale WKEK epoch v{} in workspace `{}` was signed by device `{}` of `{}` which has since been revoked; re-run with `--confirm-revoked-signer` after confirming out-of-band to recover into a fresh epoch",
            warning.wk_version,
            warning.workspace_id,
            warning.signer_device_id,
            warning.signer_user_id
        );
        return Err(
            VerificationGateError::StaleRevokedSignerConfirmationRequired {
                warning: Box::new(warning.clone()),
                message,
            },
        );
    }

    let manifest_blob_id = prefetched.retrieved.current_blob_id.clone();
    let pin_updates = VerifiedEpochPinUpdates {
        staged_identity_pins: prefetched.staged_identity_pins,
        workspace_pin_update,
        manifest_blob_id: manifest_blob_id.clone(),
    };

    Ok(VerifiedUnlockedWorkspaceEpoch {
        wkek_buf_handle,
        wkek_key_handle,
        manifest_handle,
        manifest_cipher,
        wk_version,
        manifest_blob_id,
        manifest_version_token: prefetched.manifest_version_token,
        signed_mode: prefetched.signed_mode,
        verified_authority_chain: prefetched.verified_authority_chain,
        verified_authority_hashes: prefetched.verified_authority_hashes,
        head_commitment: prefetched.head_commitment,
        head_commitment_hash: prefetched.head_commitment_hash,
        stale_revoked_signer_warning: prefetched.stale_revoked_signer_warning,
        pin_updates,
    })
}

/// **Phase 3 (Synchronous Disk I/O — CLI direct; Desktop via `tokio::task::spawn_blocking`):**
/// Persists staged `IdentityPinStore` and `WorkspaceStateStore` v2 pins atomically.
///
/// Pass `persist_wkek_pin = false` during `rotate-wkek` BEFORE `POST /v1/keys/rotate` commits so
/// `highest_wk_version` only advances after the rotation commits (while still persisting verified
/// authority & signer identity pins).
#[allow(clippy::too_many_lines)]
pub fn persist_verified_epoch_pins(
    session_store: &SessionStore,
    workspace_id: &WorkspaceId,
    updates: &VerifiedEpochPinUpdates,
    persist_wkek_pin: bool,
    now: DateTime<Utc>,
) -> Result<(), CliError> {
    if updates.staged_identity_pins.is_dirty() {
        let pin_store = IdentityPinStore::from_session_store(session_store);
        pin_store.save_snapshot(&updates.staged_identity_pins)?;
    }

    if let Some(ref next_pin) = updates.workspace_pin_update {
        let ws_store = WorkspaceStateStore::from_session_store(session_store);
        ws_store.update_security_pin(
            workspace_id,
            Some(&updates.manifest_blob_id),
            now,
            |pin| {
                // M-6: Immutable genesis anchors — populate if empty, fail closed on conflict.
                if let Some(ref next_gen_auth) = next_pin.authority_genesis_hash_hex {
                    match pin.authority_genesis_hash_hex {
                        None => pin.authority_genesis_hash_hex = Some(next_gen_auth.clone()),
                        Some(ref old_gen_auth) if old_gen_auth != next_gen_auth => {
                            return Err(CliError::security_code(
                                CODE_WORKSPACE_AUTHORITY_INVALID,
                                format!(
                                    "refusing to overwrite pinned authority_genesis_hash for workspace `{workspace_id}`"
                                ),
                            ));
                        }
                        Some(_) => {}
                    }
                }
                if let Some(next_gen_wk) = next_pin.genesis_wk_version {
                    match pin.genesis_wk_version {
                        None => pin.genesis_wk_version = Some(next_gen_wk),
                        Some(old_gen_wk) if old_gen_wk != next_gen_wk => {
                            return Err(CliError::security_code(
                                CODE_WORKSPACE_AUTHORITY_INVALID,
                                format!(
                                    "refusing to overwrite pinned genesis_wk_version ({old_gen_wk} -> {next_gen_wk}) for workspace `{workspace_id}`"
                                ),
                            ));
                        }
                        Some(_) => {}
                    }
                }
                // Monotonic authority_seq merge: advance only when >= current pin; never regress.
                if let Some(next_seq) = next_pin.last_authority_seq {
                    let current_seq = pin.last_authority_seq.unwrap_or(0);
                    if next_seq > current_seq {
                        pin.last_authority_seq = Some(next_seq);
                        if next_pin.last_authority_statement_hash_hex.is_some() {
                            pin.last_authority_statement_hash_hex
                                .clone_from(&next_pin.last_authority_statement_hash_hex);
                        }
                    } else if next_seq == current_seq {
                        if let (Some(old_h), Some(new_h)) = (
                            pin.last_authority_statement_hash_hex.as_ref(),
                            next_pin.last_authority_statement_hash_hex.as_ref(),
                        ) && old_h != new_h
                        {
                            return Err(CliError::security_code(
                                CODE_WORKSPACE_AUTHORITY_INVALID,
                                format!(
                                    "conflicting authority hash at pinned seq {current_seq} for workspace `{workspace_id}`"
                                ),
                            ));
                        }
                        if pin.last_authority_statement_hash_hex.is_none() {
                            pin.last_authority_statement_hash_hex
                                .clone_from(&next_pin.last_authority_statement_hash_hex);
                        }
                    }
                }
                if persist_wkek_pin {
                    if let Some(ref next_gen_comm) = next_pin.genesis_commitment_hash_hex {
                        match pin.genesis_commitment_hash_hex {
                            None => pin.genesis_commitment_hash_hex = Some(next_gen_comm.clone()),
                            Some(ref old_gen_comm) if old_gen_comm != next_gen_comm => {
                                return Err(CliError::security_code(
                                    CODE_WKEK_COMMITMENT_INVALID,
                                    format!(
                                        "refusing to overwrite pinned genesis_commitment_hash for workspace `{workspace_id}`"
                                    ),
                                ));
                            }
                            Some(_) => {}
                        }
                    }
                    if let Some(next_wk) = next_pin.highest_wk_version {
                        let current_wk = pin.highest_wk_version.unwrap_or(0);
                        if next_wk > current_wk {
                            pin.highest_wk_version = Some(next_wk);
                            if next_pin.last_wkek_commitment_hash_hex.is_some() {
                                pin.last_wkek_commitment_hash_hex
                                    .clone_from(&next_pin.last_wkek_commitment_hash_hex);
                            }
                            if next_pin.last_wkek_authority_seq.is_some() {
                                pin.last_wkek_authority_seq = next_pin.last_wkek_authority_seq;
                            }
                            if next_pin.last_wkek_key_commitment_hex.is_some() {
                                pin.last_wkek_key_commitment_hex
                                    .clone_from(&next_pin.last_wkek_key_commitment_hex);
                            }
                            if next_pin.last_wkek_prev_commitment_hash_hex.is_some() {
                                pin.last_wkek_prev_commitment_hash_hex
                                    .clone_from(&next_pin.last_wkek_prev_commitment_hash_hex);
                            }
                            if next_pin.last_wkek_authority_statement_hash_hex.is_some() {
                                pin.last_wkek_authority_statement_hash_hex
                                    .clone_from(&next_pin.last_wkek_authority_statement_hash_hex);
                            }
                            if next_pin.last_wkek_wrap_posture.is_some() {
                                pin.last_wkek_wrap_posture
                                    .clone_from(&next_pin.last_wkek_wrap_posture);
                            }
                            if next_pin.last_wkek_payload_cipher_suite.is_some() {
                                pin.last_wkek_payload_cipher_suite
                                    .clone_from(&next_pin.last_wkek_payload_cipher_suite);
                            }
                            if next_pin.last_wkek_recipient_devices_hash_hex.is_some() {
                                pin.last_wkek_recipient_devices_hash_hex
                                    .clone_from(&next_pin.last_wkek_recipient_devices_hash_hex);
                            }
                        } else if next_wk == current_wk {
                            if let (Some(old_h), Some(new_h)) = (
                                pin.last_wkek_commitment_hash_hex.as_ref(),
                                next_pin.last_wkek_commitment_hash_hex.as_ref(),
                            ) && old_h != new_h
                            {
                                return Err(CliError::security_code(
                                    CODE_WKEK_COMMITMENT_INVALID,
                                    format!(
                                        "conflicting WKEK commitment hash at pinned v{current_wk} for workspace `{workspace_id}`"
                                    ),
                                ));
                            }
                            if pin.last_wkek_commitment_hash_hex.is_none() {
                                pin.last_wkek_commitment_hash_hex
                                    .clone_from(&next_pin.last_wkek_commitment_hash_hex);
                            }
                        }
                    }
                    for (res_id, new_res_pin) in &next_pin.resource_commitment_pins {
                        if let Some(existing_res_pin) = pin.resource_commitment_pins.get(res_id) {
                            let merged = merge_single_resource_commitment_pin(
                                res_id,
                                existing_res_pin,
                                new_res_pin,
                                true,
                            )?;
                            pin.resource_commitment_pins
                                .insert(res_id.clone(), merged);
                        } else {
                            pin.record_resource_commitment_pin(res_id, new_res_pin.clone())?;
                        }
                    }
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}

/// High-level CLI convenience wrapper executing Load -> Phase 1 -> Phase 2 -> Phase 3 in sequence.
#[allow(clippy::too_many_arguments)]
pub async fn verify_and_unlock_workspace_epoch(
    api: &VeilApiClient,
    session_store: &SessionStore,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    device_id: &DeviceId,
    retrieved: KeyEnvelopeAccessResponseDto,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    op_registry: &PurgeRegistry,
    backend: Option<&dyn StorageBackend>,
    mode: EpochVerificationMode,
    persist_wkek_pin: bool,
    require_blob_commitments: bool,
    now: DateTime<Utc>,
    policy: MemoryLockPolicy,
) -> Result<VerifiedUnlockedWorkspaceEpoch, VerificationGateError> {
    let ws_store = WorkspaceStateStore::from_session_store(session_store);
    let local_ws = ws_store.load_optional_v2(workspace_id)?;
    let pin_store = IdentityPinStore::from_session_store(session_store);
    let identity_pins = pin_store.load_snapshot()?;

    let prefetched = prefetch_and_verify_workspace_epoch_metadata(
        api,
        session,
        workspace_id,
        retrieved,
        local_ws.as_ref(),
        identity_pins,
        backend,
        mode,
        now,
    )
    .await?
    .with_require_blob_commitments(require_blob_commitments);

    let unlocked = verify_and_unwrap_prefetched_epoch(
        prefetched,
        device_id,
        keypair_handle,
        op_registry,
        policy,
    )?;

    persist_verified_epoch_pins(
        session_store,
        workspace_id,
        &unlocked.pin_updates,
        persist_wkek_pin,
        now,
    )?;

    Ok(unlocked)
}

/// Verified active recipient device key material returned by
/// [`verify_recipient_devices_against_roster`], constructed strictly from the verified signed
/// `DeviceRosterEntry` whenever signed rosters are active (stopping key substitution & injection).
#[derive(Debug, Clone)]
pub struct VerifiedRecipientDevice {
    /// Owning user identifier.
    pub user_id: String,
    /// Active opaque device identifier.
    pub device_id: String,
    /// Verified KEM public key (`X25519` or `X25519 + ML-KEM-768`).
    pub pubkey: RecipientDevicePublicKey,
    /// Verified 32-byte Ed25519 `DPK_d` (present for all signed-roster / v3 devices).
    pub device_signing_pk: Option<Ed25519VerifyingKey>,
}

/// Verifies server-returned device directory entries for `target_user_id` against their signed
/// `DeviceRosterStatement` chain and `IdentityPinStore` BEFORE wrapping any `FileKeyEnvelope`
/// or `WorkspaceKeyEnvelope`.
///
/// Enforces:
/// - Anti-stripping: fails closed if `authority_pinned_root_pk.is_some()` or an `IdentityPin`
///   already exists and the server omitted `root_identity` / `roster_statement`.
/// - `WorkspaceAuthorityStatement` precedence over blind TOFU.
/// - Rollback, equivocation, and `device_kem_floors` anti-PQ-downgrade checks.
/// - Anti-key-substitution, anti-unauthorized-device-injection, and anti-omission directory
///   cross-check.
/// - Local device keystore verification when `local_caller_check` is `Some((store, caller_dev_id))`.
/// - `--require-pq` enforcement on every active recipient device.
/// - Rolling compatibility fallback ONLY when `authority_pinned_root_pk.is_none()`, no local pin
///   exists, and the server returned no `root_identity` / roster statements.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn verify_recipient_devices_against_roster(
    server_url: &str,
    target_user_id: &UserId,
    directory_devices: &[DirectoryDeviceView<'_>],
    root_identity: Option<&AccountRootIdentitySummaryDto>,
    roster_statement: Option<&DeviceRosterStatementDto>,
    roster_statements: &[DeviceRosterStatementDto],
    authority_pinned_root_pk: Option<&Ed25519VerifyingKey>,
    identity_pins: &mut IdentityPinsSnapshot,
    local_caller_check: Option<(&SessionStore, &DeviceId)>,
    require_pq: bool,
    now: DateTime<Utc>,
) -> Result<(Vec<VerifiedRecipientDevice>, Option<DeviceRosterStatement>), CliError> {
    let outcome = identity_pins.verify_server_roster_response(
        server_url,
        target_user_id,
        root_identity,
        roster_statement,
        roster_statements,
        authority_pinned_root_pk,
        now,
    )?;

    if let Some(verified) = outcome {
        verify_directory_devices_against_roster(target_user_id, directory_devices, &verified.head)?;

        let mut verified_devices = Vec::new();
        let mut caller_device_seen = false;
        for entry in &verified.head.entries {
            if entry.status != RosterDeviceStatus::Active {
                continue;
            }
            let pubkey = recipient_pubkey_from_roster_entry(entry)?;
            pubkey.ensure_pq_if_required(&entry.device_id, require_pq)?;
            let dpk = entry.device_verifying_key().map_err(|err| {
                CliError::security_code(
                    CODE_DEVICE_ROSTER_UNVERIFIED,
                    format!(
                        "invalid Ed25519 DPK_d in signed roster for device `{}`: {err}",
                        entry.device_id
                    ),
                )
            })?;

            if let Some((session_store, caller_dev_id)) = local_caller_check {
                let dev_id = DeviceId::new(&entry.device_id)?;
                if &dev_id == caller_dev_id {
                    caller_device_seen = true;
                }
                verify_pubkey_against_local_keystore(
                    session_store,
                    target_user_id.as_str(),
                    &dev_id,
                    &pubkey,
                    Some(&dpk),
                )?;
            }

            verified_devices.push(VerifiedRecipientDevice {
                user_id: target_user_id.as_str().to_owned(),
                device_id: entry.device_id.clone(),
                pubkey,
                device_signing_pk: Some(dpk),
            });
        }

        if let Some((_, caller_dev_id)) = local_caller_check
            && !caller_device_seen
        {
            return Err(CliError::CapabilityDenied(format!(
                "active caller device `{caller_dev_id}` is missing or not active in signed device roster"
            )));
        }

        return Ok((verified_devices, Some(verified.head)));
    }

    // Rolling-compatibility legacy unsigned fallback (only reached when unbootstrapped & unpinned).
    let mut verified_devices = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut caller_device_seen = false;

    for dev in directory_devices {
        if dev.status != "active" {
            continue;
        }
        if dev.user_id != target_user_id.as_str() {
            return Err(CliError::CapabilityDenied(format!(
                "directory device `{}` belongs to `{}` instead of `{target_user_id}`",
                dev.device_id, dev.user_id
            )));
        }
        if !seen_ids.insert(dev.device_id.to_owned()) {
            continue;
        }
        let dev_id = DeviceId::new(dev.device_id)?;
        let pubkey = recipient_pubkey_from_directory_view(dev)?;
        pubkey.ensure_pq_if_required(dev.device_id, require_pq)?;
        let dpk = dev
            .public_key_ed25519_b64
            .map(|b64| {
                let raw = BASE64_STANDARD.decode(b64.trim()).map_err(|_| {
                    CliError::CapabilityDenied(format!(
                        "invalid Base64 Ed25519 DPK_d for device `{}`",
                        dev.device_id
                    ))
                })?;
                Ed25519VerifyingKey::try_from_slice(&raw).map_err(CliError::from)
            })
            .transpose()?;

        if let Some((session_store, caller_dev_id)) = local_caller_check {
            if &dev_id == caller_dev_id {
                caller_device_seen = true;
            }
            verify_pubkey_against_local_keystore(
                session_store,
                target_user_id.as_str(),
                &dev_id,
                &pubkey,
                dpk.as_ref(),
            )?;
        }

        verified_devices.push(VerifiedRecipientDevice {
            user_id: target_user_id.as_str().to_owned(),
            device_id: dev.device_id.to_owned(),
            pubkey,
            device_signing_pk: dpk,
        });
    }

    if let Some((_, caller_dev_id)) = local_caller_check
        && !caller_device_seen
    {
        return Err(CliError::CapabilityDenied(format!(
            "active caller device `{caller_dev_id}` is missing or not active in GET /v1/devices"
        )));
    }

    Ok((verified_devices, None))
}

fn verify_pubkey_against_local_keystore(
    session_store: &SessionStore,
    expected_user_id: &str,
    device_id: &DeviceId,
    server_pubkey: &RecipientDevicePublicKey,
    server_dpk: Option<&Ed25519VerifyingKey>,
) -> Result<(), CliError> {
    let ks_path = session_store.device_keystore_path(device_id);
    if !ks_path.exists() {
        return Ok(());
    }
    let ks = EncryptedDeviceKeystore::load(&ks_path)?;
    if ks.user_id != expected_user_id || ks.device_id != device_id.as_str() {
        return Err(CliError::CapabilityDenied(format!(
            "local keystore at `{}` identity mismatch for device `{device_id}`",
            ks_path.display()
        )));
    }
    let local_kem_pk = RecipientDevicePublicKey::from_keystore(&ks)?;
    if &local_kem_pk != server_pubkey {
        return Err(CliError::CapabilityDenied(format!(
            "server key directory public key for local device `{device_id}` conflicts with local AEAD keystore (possible downgrade or key substitution)"
        )));
    }
    if let Some(ref local_signing_b64) = ks.public_key_signing_b64 {
        let local_signing_bytes = BASE64_STANDARD
            .decode(local_signing_b64.trim())
            .map_err(|_| CliError::Config("local keystore Ed25519 key malformed".to_owned()))?;
        let local_signing_vk = Ed25519VerifyingKey::try_from_slice(&local_signing_bytes)?;
        let Some(srv_dpk) = server_dpk else {
            return Err(CliError::CapabilityDenied(format!(
                "server omitted Ed25519 DPK_d for local v3 device `{device_id}`"
            )));
        };
        if !constant_time_eq_digest(local_signing_vk.as_bytes(), srv_dpk.as_bytes()) {
            return Err(CliError::CapabilityDenied(format!(
                "server Ed25519 DPK_d for local device `{device_id}` conflicts with local v3 keystore"
            )));
        }
    }
    Ok(())
}

/// Converts a verified [`DeviceRosterEntry`] into a [`RecipientDevicePublicKey`].
pub fn recipient_pubkey_from_roster_entry(
    entry: &DeviceRosterEntry,
) -> Result<RecipientDevicePublicKey, CliError> {
    let x25519 = X25519PublicKey::from_bytes(entry.public_key_x25519);
    match entry.kem_algorithm {
        RosterKemAlgorithm::X25519 => Ok(RecipientDevicePublicKey::Classical(x25519)),
        RosterKemAlgorithm::X25519MlKem768 => {
            let ml_kem_768 =
                MlKem768PublicKey::try_from_slice(&entry.public_key_mlkem).map_err(|err| {
                    CliError::security_code(
                        CODE_DEVICE_ROSTER_UNVERIFIED,
                        format!(
                            "invalid ML-KEM-768 public key in signed roster for device `{}`: {err}",
                            entry.device_id
                        ),
                    )
                })?;
            Ok(RecipientDevicePublicKey::Hybrid(Box::new(
                HybridPublicKey { x25519, ml_kem_768 },
            )))
        }
    }
}

fn recipient_pubkey_from_directory_view(
    dev: &DirectoryDeviceView<'_>,
) -> Result<RecipientDevicePublicKey, CliError> {
    let x_bytes = BASE64_STANDARD
        .decode(dev.public_key_b64.trim())
        .map_err(|_| {
            CliError::CapabilityDenied(format!(
                "invalid Base64 X25519 public key for device `{}`",
                dev.device_id
            ))
        })?;
    let x_arr: [u8; 32] = x_bytes.try_into().map_err(|_| {
        CliError::CapabilityDenied(format!(
            "X25519 public key for device `{}` must be 32 bytes",
            dev.device_id
        ))
    })?;
    let x25519 = X25519PublicKey::from_bytes(x_arr);
    match dev.algorithm {
        "x25519" => Ok(RecipientDevicePublicKey::Classical(x25519)),
        "x25519-mlkem768" => {
            let mlkem_b64 = dev.public_key_mlkem768_b64.ok_or_else(|| {
                CliError::CapabilityDenied(format!(
                    "device `{}` advertises x25519-mlkem768 without public_key_mlkem768_b64",
                    dev.device_id
                ))
            })?;
            let mlkem_bytes = BASE64_STANDARD.decode(mlkem_b64.trim()).map_err(|_| {
                CliError::CapabilityDenied(format!(
                    "invalid Base64 ML-KEM-768 key for device `{}`",
                    dev.device_id
                ))
            })?;
            let ml_kem_768 = MlKem768PublicKey::try_from_slice(&mlkem_bytes)?;
            Ok(RecipientDevicePublicKey::Hybrid(Box::new(
                HybridPublicKey { x25519, ml_kem_768 },
            )))
        }
        other => Err(CliError::CapabilityDenied(format!(
            "unsupported device KEM algorithm `{other}` for device `{}`",
            dev.device_id
        ))),
    }
}

async fn download_manifest_if_backend(
    backend: Option<&dyn StorageBackend>,
    workspace_id: &WorkspaceId,
    manifest_blob_id: &str,
) -> Result<(Option<Vec<u8>>, Option<VersionToken>, Option<String>), VerificationGateError> {
    let Some(storage) = backend else {
        return Ok((None, None, None));
    };
    let storage_ws_id = workspace_id.to_storage_id().map_err(CliError::from)?;
    let blob_id = BlobId::new(manifest_blob_id).map_err(CliError::from)?;
    let addr = BlobAddress::new(storage_ws_id, blob_id);
    let (bytes, meta) = storage
        .get_blob(&addr)
        .await
        .map_err(CliError::from)?
        .into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES)
        .await
        .map_err(CliError::from)?;
    Ok((
        Some(bytes),
        Some(meta.version),
        Some(meta.id.as_str().to_owned()),
    ))
}

async fn prefetch_manifest_blob_signer_roster(
    api: &VeilApiClient,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    retrieved: &KeyEnvelopeAccessResponseDto,
    signer_roster_cache: Option<&BTreeMap<String, Vec<DeviceRosterStatement>>>,
) -> Result<Option<Vec<DeviceRosterStatement>>, VerificationGateError> {
    let Some(comm) =
        extract_and_cross_check_blob_commitment(retrieved).map_err(map_cli_to_gate_error)?
    else {
        return Ok(None);
    };
    if let Some(cached) = signer_roster_cache.and_then(|c| c.get(&comm.signer_user_id)) {
        return Ok(Some(cached.clone()));
    }
    let signer_uid =
        UserId::new(&comm.signer_user_id).map_err(|err| VerificationGateError::Security {
            code: ERR_BLOB_ROLLBACK_DETECTED,
            message: format!(
                "invalid manifest commitment signer_user_id `{}`: {err}",
                comm.signer_user_id
            ),
        })?;
    let hist_resp = api
        .get_historical_signer_roster(
            &session.access_token,
            workspace_id,
            &signer_uid,
            None,
            None,
        )
        .await
        .map_err(|err| VerificationGateError::Security {
            code: ERR_BLOB_ROLLBACK_DETECTED,
            message: format!(
                "failed to fetch historical signer roster for manifest commitment signer `{}`: {err}",
                comm.signer_user_id
            ),
        })?;
    let mut stmts = Vec::with_capacity(hist_resp.statements.len());
    for dto in &hist_resp.statements {
        stmts.push(dto.to_statement().map_err(map_cli_to_gate_error)?);
    }
    Ok(Some(stmts))
}

/// Helper to populate `WorkspaceSecurityPinV2` authority fields from a verified authority chain,
/// clamping monotonically if a concurrent writer already persisted a strictly higher `authority_seq`.
pub fn update_authority_pin_fields(
    pin: &mut WorkspaceSecurityPinV2,
    authority: &VerifiedWorkspaceAuthorityChain,
) {
    if let (Some(genesis), Some(genesis_hash), Some(latest), Some(latest_hash)) = (
        authority.statements.first(),
        authority.hashes.first(),
        authority.statements.last(),
        authority.hashes.last(),
    ) {
        pin.authority_genesis_hash_hex = Some(hex::encode(genesis_hash));
        pin.genesis_wk_version = Some(genesis.genesis_wk_version);
        let should_advance = pin
            .last_authority_seq
            .is_none_or(|existing_seq| latest.authority_seq >= existing_seq);
        if should_advance {
            pin.last_authority_seq = Some(latest.authority_seq);
            pin.last_authority_statement_hash_hex = Some(hex::encode(latest_hash));
        }
    }
}

/// Helper to populate `WorkspaceSecurityPinV2` WKEK commitment + offline `key_chain` baseline fields,
/// clamping monotonically if a concurrent writer already persisted a strictly higher `wk_version`.
pub fn update_wkek_pin_fields(
    pin: &mut WorkspaceSecurityPinV2,
    commitment: &WkekEpochCommitment,
    commitment_hash: &[u8; 32],
) {
    if pin.genesis_commitment_hash_hex.is_none()
        && pin
            .genesis_wk_version
            .is_some_and(|g| g == commitment.wk_version)
    {
        pin.genesis_commitment_hash_hex = Some(hex::encode(commitment_hash));
    }
    let should_advance = pin
        .highest_wk_version
        .is_none_or(|existing_wk| commitment.wk_version >= existing_wk);
    if should_advance {
        pin.highest_wk_version = Some(commitment.wk_version);
        pin.last_wkek_commitment_hash_hex = Some(hex::encode(commitment_hash));
        pin.last_wkek_authority_seq = Some(commitment.authority_seq);
        pin.last_wkek_key_commitment_hex = Some(hex::encode(commitment.wkek_key_commitment));
        pin.last_wkek_prev_commitment_hash_hex = Some(hex::encode(commitment.prev_commitment_hash));
        pin.last_wkek_authority_statement_hash_hex =
            Some(hex::encode(commitment.authority_statement_hash));
        pin.last_wkek_wrap_posture = Some(commitment.wrap_posture.as_str().to_owned());
        pin.last_wkek_payload_cipher_suite =
            Some(commitment.payload_cipher_suite.as_str().to_owned());
        pin.last_wkek_recipient_devices_hash_hex =
            Some(hex::encode(commitment.recipient_devices_hash));
    }
}

fn decode_hex_32_gate(
    raw: &str,
    code: &'static str,
    label: &str,
) -> Result<[u8; 32], VerificationGateError> {
    let bytes = hex::decode(raw.trim()).map_err(|_| VerificationGateError::Security {
        code,
        message: format!("invalid hex in {label}"),
    })?;
    bytes
        .try_into()
        .map_err(|_| VerificationGateError::Security {
            code,
            message: format!("{label} must be 32 bytes (64 hex chars)"),
        })
}

fn decode_hex_32_opt(raw: &str) -> Option<[u8; 32]> {
    hex::decode(raw.trim()).ok()?.try_into().ok()
}

fn map_cli_to_gate_error(err: CliError) -> VerificationGateError {
    if let Some(code) = err.error_code() {
        let static_code = match code {
            CODE_IDENTITY_KEY_MISMATCH => Some(CODE_IDENTITY_KEY_MISMATCH),
            CODE_DEVICE_ROSTER_ROLLBACK => Some(CODE_DEVICE_ROSTER_ROLLBACK),
            CODE_DEVICE_ROSTER_EQUIVOCATION => Some(CODE_DEVICE_ROSTER_EQUIVOCATION),
            CODE_DEVICE_ROSTER_UNVERIFIED => Some(CODE_DEVICE_ROSTER_UNVERIFIED),
            CODE_WORKSPACE_AUTHORITY_INVALID => Some(CODE_WORKSPACE_AUTHORITY_INVALID),
            CODE_WKEK_COMMITMENT_INVALID => Some(CODE_WKEK_COMMITMENT_INVALID),
            CODE_SIGNED_AUTHORITY_REQUIRED => Some(CODE_SIGNED_AUTHORITY_REQUIRED),
            CODE_PQ_HYBRID_KEM_REQUIRED => Some(CODE_PQ_HYBRID_KEM_REQUIRED),
            CODE_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED => {
                Some(CODE_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED)
            }
            ERR_BLOB_ROLLBACK_DETECTED => Some(ERR_BLOB_ROLLBACK_DETECTED),
            ERR_MANIFEST_ROLLBACK_DETECTED => Some(ERR_MANIFEST_ROLLBACK_DETECTED),
            _ => None,
        };
        if let Some(c) = static_code {
            return VerificationGateError::Security {
                code: c,
                message: err.to_string(),
            };
        }
    }
    VerificationGateError::Cli(err)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use veil_crypto::{
        Ed25519SigningKey, HybridClientKeyPair, UnsignedDeviceRosterStatement,
        UnsignedWkekEpochCommitment, UnsignedWorkspaceAuthorityStatement, WkekRecipientDevice,
        WrappedWorkspaceKeyLink, compute_recipient_devices_hash, compute_wkek_key_commitment,
        generate_symmetric_key, sign_device_roster_statement, sign_wkek_epoch_commitment,
        sign_workspace_authority_statement,
    };

    use super::*;
    use crate::capability::{CapabilityAccessMode, CapabilityClaimsDto, SignedCapabilityClaimDto};
    use crate::client::{WKEK_EPOCH_STATUS_STALE, WrappedKeyEnvelopeDto};
    use crate::envelope_codec::{WORKSPACE_MANIFEST_RESOURCE_ID, wrap_workspace_key_for_server};

    fn dummy_retrieved(
        ws_id: &str,
        wk_version: u32,
        env: WrappedKeyEnvelopeDto,
        epoch_status: &str,
    ) -> KeyEnvelopeAccessResponseDto {
        let now = Utc::now();
        KeyEnvelopeAccessResponseDto {
            workspace_id: ws_id.to_owned(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            current_blob_id: "blob_test_manifest".to_owned(),
            current_key_version: wk_version,
            user_id: "usr_alice".to_owned(),
            device_id: "dev_alice_1".to_owned(),
            totp_verified: true,
            totp_verified_at: now,
            envelopes: vec![env],
            workspace_wrapped_dek: None,
            current_wk_version: Some(wk_version),
            wkek_epoch_status: Some(epoch_status.to_owned()),
            wkek_stale_reason: None,
            wkek_stale_since: None,
            capability_claim: SignedCapabilityClaimDto {
                claims: CapabilityClaimsDto {
                    claim_id: Uuid::new_v4(),
                    user_id: "usr_alice".to_owned(),
                    device_id: "dev_alice_1".to_owned(),
                    workspace_id: ws_id.to_owned(),
                    resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
                    key_version: wk_version,
                    access_mode: CapabilityAccessMode::Editable,
                    watermark_required: false,
                    watermark_label: None,
                    retrieval_nonce: Some("nonce".to_owned()),
                    issued_at: now,
                    expires_at: now,
                    server_key_id: "cap_ed25519_0000000000000000".to_owned(),
                    current_blob_id: None,
                    current_blob_sha256_hex: None,
                    current_revision: None,
                },
                signature_algorithm: "ed25519".to_owned(),
                signature_b64: "AA==".to_owned(),
            },
            active_recipient_user_ids: vec!["usr_alice".to_owned()],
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
        }
    }

    fn input_to_wrapped_dto(
        ws_id: &str,
        input: crate::client::WrappedEnvelopeInputDto,
    ) -> WrappedKeyEnvelopeDto {
        WrappedKeyEnvelopeDto {
            envelope_id: Uuid::new_v4(),
            workspace_id: ws_id.to_owned(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            recipient_user_id: input.recipient_user_id,
            recipient_device_id: input.recipient_device_id,
            key_version: input.key_version,
            wrap_algorithm: input.wrap_algorithm,
            payload_cipher_suite: input.payload_cipher_suite,
            ephemeral_public_key_b64: input.ephemeral_public_key_b64,
            kem_ciphertext_b64: input.kem_ciphertext_b64,
            nonce_b64: input.nonce_b64,
            wrapped_key_ciphertext_b64: input.wrapped_key_ciphertext_b64,
            integrity_tag_b64: input.integrity_tag_b64,
            aad_context_b64: input.aad_context_b64,
            status: "active".to_owned(),
            created_at: Utc::now(),
            revoked_at: None,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn phase2_gate_enforces_hkdf_confirmation_key_chain_continuity_and_revoked_signer_confirmation()
    {
        let ws_id = WorkspaceId::new("ws_11111111-2222-4333-8444-555555555555").unwrap();
        let crypto_ws = ws_id.to_crypto_id().unwrap();
        let dev_id = DeviceId::new("dev_alice_1").unwrap();
        let registry = PurgeRegistry::new();
        let now = Utc::now();

        let hybrid_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let hybrid_pk = hybrid_kp.public_key().clone();
        let pubkey = RecipientDevicePublicKey::Hybrid(Box::new(hybrid_pk.clone()));
        let keypair_handle =
            registry.register_secret(UnlockedDeviceKeypair::Hybrid(Box::new(hybrid_kp)));

        let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let rpk = rsk.verifying_key().unwrap();
        let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dpk = dsk.verifying_key().unwrap();

        let auth_stmt = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_id.as_str().to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_alice".to_owned(),
                issued_at: now.timestamp(),
                members: vec![veil_crypto::WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rpk.as_bytes().to_vec(),
                }],
            },
            &rsk,
        )
        .unwrap();
        let auth_hash = hash_workspace_authority_statement(&auth_stmt).unwrap();

        let wkek1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let wkek2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();

        let rec_dev = WkekRecipientDevice {
            user_id: "usr_alice".to_owned(),
            device_id: "dev_alice_1".to_owned(),
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *hybrid_pk.x25519.as_bytes(),
            public_key_mlkem768: hybrid_pk.ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: dpk,
        };
        let rec_hash = compute_recipient_devices_hash(&[rec_dev]).unwrap();

        let kc1 = compute_wkek_key_commitment(
            &wkek1,
            ws_id.as_str(),
            1,
            &[0u8; 32],
            1,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let comm1 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 1,
                prev_commitment_hash: [0u8; 32],
                authority_seq: 1,
                authority_statement_hash: auth_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc1,
                issued_at: now.timestamp(),
                signer_user_id: "usr_alice".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_alice_1".to_owned()),
            },
            &dsk,
        )
        .unwrap();
        let comm1_hash = comm1.commitment_hash().unwrap();

        let kc2 = compute_wkek_key_commitment(
            &wkek2,
            ws_id.as_str(),
            2,
            &comm1_hash,
            1,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let comm2 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 2,
                prev_commitment_hash: comm1_hash,
                authority_seq: 1,
                authority_statement_hash: auth_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc2,
                issued_at: now.timestamp() + 10,
                signer_user_id: "usr_alice".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_revoked_admin".to_owned()),
            },
            &dsk,
        )
        .unwrap();
        let comm2_hash = comm2.commitment_hash().unwrap();

        // Seal manifest under wkek2 with valid key_chain link 2 -> 1.
        let mut manifest = WorkspaceManifest::new(crypto_ws.clone(), "Team", 1, now, now).unwrap();
        let link = WrappedWorkspaceKeyLink::wrap(
            &wkek1,
            &wkek2,
            ws_id.as_str(),
            1,
            2,
            CipherSuite::Aes256Gcm,
        )
        .unwrap();
        manifest.record_wkek_link(link).unwrap();
        let wkek2_pk = PayloadKey::from_secret_buffer(wkek2.try_clone().unwrap()).unwrap();
        let valid_manifest_bytes = EncryptedWorkspaceManifest::seal(
            &crypto_ws,
            &manifest,
            CipherSuite::Aes256Gcm,
            &wkek2_pk,
            WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap()
        .to_bytes()
        .unwrap();

        let env2 = input_to_wrapped_dto(
            ws_id.as_str(),
            wrap_workspace_key_for_server(
                &wkek2,
                ws_id.as_str(),
                "usr_alice",
                "dev_alice_1",
                CipherSuite::Aes256Gcm,
                2,
                &pubkey,
                true,
            )
            .unwrap(),
        );

        let warning = StaleRevokedSignerWarning {
            workspace_id: ws_id.as_str().to_owned(),
            wk_version: 2,
            signer_user_id: "usr_admin".to_owned(),
            signer_device_id: "dev_revoked_admin".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            revoked_at: Some(now.timestamp() + 20),
        };

        // 1) Stale revoked signer without confirmation -> StaleRevokedSignerConfirmationRequired!
        let prefetched_unconfirmed = PrefetchedWorkspaceEpoch {
            workspace_id: ws_id.clone(),
            mode: EpochVerificationMode::RotateWkekRecovery {
                confirm_revoked_signer: false,
            },
            retrieved: dummy_retrieved(ws_id.as_str(), 2, env2.clone(), WKEK_EPOCH_STATUS_STALE),
            signed_mode: true,
            verified_authority_chain: vec![auth_stmt.clone()],
            verified_authority_hashes: vec![auth_hash],
            genesis_wk_version: Some(1),
            head_commitment: Some(comm2.clone()),
            head_commitment_hash: Some(comm2_hash),
            genesis_commitment_hash: Some(comm1_hash),
            local_highest_wk_version: Some(1),
            pinned_baseline_commitment: Some(comm1.clone()),
            offline_pinned_baseline: None,
            stale_revoked_signer_warning: Some(warning.clone()),
            manifest_bytes: Some(valid_manifest_bytes.clone()),
            manifest_actual_blob_id: None,
            manifest_version_token: None,
            local_manifest_pin: None,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: IdentityPinsSnapshot::default(),
            workspace_pin_update: None,
            require_blob_commitments: false,
        };
        let err = verify_and_unwrap_prefetched_epoch(
            prefetched_unconfirmed,
            &dev_id,
            &keypair_handle,
            &registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            VerificationGateError::StaleRevokedSignerConfirmationRequired { .. }
        ));
        assert_eq!(
            err.error_code(),
            Some(CODE_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED)
        );

        // 2) Same stale revoked signer WITH confirm_revoked_signer = true -> succeeds!
        let prefetched_confirmed = PrefetchedWorkspaceEpoch {
            workspace_id: ws_id.clone(),
            mode: EpochVerificationMode::RotateWkekRecovery {
                confirm_revoked_signer: true,
            },
            retrieved: dummy_retrieved(ws_id.as_str(), 2, env2.clone(), WKEK_EPOCH_STATUS_STALE),
            signed_mode: true,
            verified_authority_chain: vec![auth_stmt.clone()],
            verified_authority_hashes: vec![auth_hash],
            genesis_wk_version: Some(1),
            head_commitment: Some(comm2.clone()),
            head_commitment_hash: Some(comm2_hash),
            genesis_commitment_hash: Some(comm1_hash),
            local_highest_wk_version: Some(1),
            pinned_baseline_commitment: Some(comm1.clone()),
            offline_pinned_baseline: None,
            stale_revoked_signer_warning: Some(warning.clone()),
            manifest_bytes: Some(valid_manifest_bytes),
            manifest_actual_blob_id: None,
            manifest_version_token: None,
            local_manifest_pin: None,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: IdentityPinsSnapshot::default(),
            workspace_pin_update: None,
            require_blob_commitments: false,
        };
        let unlocked = verify_and_unwrap_prefetched_epoch(
            prefetched_confirmed,
            &dev_id,
            &keypair_handle,
            &registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
        assert_eq!(unlocked.wk_version, 2);
        unlocked.purge_secrets();

        // 3) Malicious fabricated key_chain (wrapping a FAKE wkek1') MUST FAIL EVEN WITH confirm_revoked_signer = true!
        let fake_wkek1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let mut fake_manifest =
            WorkspaceManifest::new(crypto_ws.clone(), "Team", 1, now, now).unwrap();
        let fake_link = WrappedWorkspaceKeyLink::wrap(
            &fake_wkek1,
            &wkek2,
            ws_id.as_str(),
            1,
            2,
            CipherSuite::Aes256Gcm,
        )
        .unwrap();
        fake_manifest.record_wkek_link(fake_link).unwrap();
        let fake_manifest_bytes = EncryptedWorkspaceManifest::seal(
            &crypto_ws,
            &fake_manifest,
            CipherSuite::Aes256Gcm,
            &wkek2_pk,
            WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap()
        .to_bytes()
        .unwrap();

        let prefetched_fake_chain = PrefetchedWorkspaceEpoch {
            workspace_id: ws_id.clone(),
            mode: EpochVerificationMode::RotateWkekRecovery {
                confirm_revoked_signer: true,
            },
            retrieved: dummy_retrieved(ws_id.as_str(), 2, env2, WKEK_EPOCH_STATUS_STALE),
            signed_mode: true,
            verified_authority_chain: vec![auth_stmt],
            verified_authority_hashes: vec![auth_hash],
            genesis_wk_version: Some(1),
            head_commitment: Some(comm2),
            head_commitment_hash: Some(comm2_hash),
            genesis_commitment_hash: Some(comm1_hash),
            local_highest_wk_version: Some(1),
            pinned_baseline_commitment: Some(comm1),
            offline_pinned_baseline: None,
            stale_revoked_signer_warning: Some(warning),
            manifest_bytes: Some(fake_manifest_bytes),
            manifest_actual_blob_id: None,
            manifest_version_token: None,
            local_manifest_pin: None,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: IdentityPinsSnapshot::default(),
            workspace_pin_update: None,
            require_blob_commitments: false,
        };
        let fake_err = verify_and_unwrap_prefetched_epoch(
            prefetched_fake_chain,
            &dev_id,
            &keypair_handle,
            &registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap_err();
        assert_eq!(fake_err.error_code(), Some(CODE_WKEK_COMMITMENT_INVALID));

        // 4) Forged WKEK (envelope wraps a different WKEK than committed in comm2) -> fails HKDF check!
        let forged_wkek = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let forged_env = input_to_wrapped_dto(
            ws_id.as_str(),
            wrap_workspace_key_for_server(
                &forged_wkek,
                ws_id.as_str(),
                "usr_alice",
                "dev_alice_1",
                CipherSuite::Aes256Gcm,
                2,
                &pubkey,
                true,
            )
            .unwrap(),
        );
        let prefetched_forged = PrefetchedWorkspaceEpoch {
            workspace_id: ws_id.clone(),
            mode: EpochVerificationMode::ActiveWrite { require_pq: true },
            retrieved: dummy_retrieved(ws_id.as_str(), 2, forged_env, WKEK_EPOCH_STATUS_ACTIVE),
            signed_mode: true,
            verified_authority_chain: Vec::new(),
            verified_authority_hashes: Vec::new(),
            genesis_wk_version: Some(1),
            head_commitment: Some(
                sign_wkek_epoch_commitment(
                    UnsignedWkekEpochCommitment {
                        workspace_id: ws_id.as_str().to_owned(),
                        wk_version: 2,
                        prev_commitment_hash: comm1_hash,
                        authority_seq: 1,
                        authority_statement_hash: auth_hash,
                        wrap_posture: WkekWrapPosture::StrictPqHybrid,
                        payload_cipher_suite: CipherSuite::Aes256Gcm,
                        recipient_devices_hash: rec_hash,
                        wkek_key_commitment: kc2,
                        issued_at: now.timestamp() + 10,
                        signer_user_id: "usr_alice".to_owned(),
                        signer_root_generation: 1,
                        signer_roster_seq: 1,
                        signer_device_id: Some("dev_alice_1".to_owned()),
                    },
                    &dsk,
                )
                .unwrap(),
            ),
            head_commitment_hash: Some(comm2_hash),
            genesis_commitment_hash: Some(comm1_hash),
            local_highest_wk_version: None,
            pinned_baseline_commitment: None,
            offline_pinned_baseline: None,
            stale_revoked_signer_warning: None,
            manifest_bytes: None,
            manifest_actual_blob_id: None,
            manifest_version_token: None,
            local_manifest_pin: None,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: IdentityPinsSnapshot::default(),
            workspace_pin_update: None,
            require_blob_commitments: false,
        };
        let forged_err = verify_and_unwrap_prefetched_epoch(
            prefetched_forged,
            &dev_id,
            &keypair_handle,
            &registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap_err();
        assert_eq!(forged_err.error_code(), Some(CODE_WKEK_COMMITMENT_INVALID));

        // 5) Recipient roster verifier rejects unauthorized device injection & key substitution.
        let bob_signing_key = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let bob_verifying_key = bob_signing_key.verifying_key().unwrap();
        let bob_uid = UserId::new("usr_bob").unwrap();
        let bob_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let bob_device_signing = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let bob_device_verifying = bob_device_signing.verifying_key().unwrap();
        let bob_entry = DeviceRosterEntry {
            device_id: "dev_bob_1".to_owned(),
            status: RosterDeviceStatus::Active,
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *bob_kp.public_key().x25519.as_bytes(),
            public_key_mlkem: bob_kp.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: *bob_device_verifying.as_bytes(),
            enrolled_at: now.timestamp(),
            revoked_at: None,
        };
        let bob_stmt = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_bob".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: now.timestamp(),
                entries: vec![bob_entry.clone()],
            },
            &bob_signing_key,
        )
        .unwrap();
        let bob_hash = veil_crypto::hash_device_roster_statement(&bob_stmt).unwrap();
        let bob_stmt_dto = DeviceRosterStatementDto {
            format_version: bob_stmt.format_version,
            signature_algorithm: bob_stmt.signature_algorithm.as_str().to_owned(),
            user_id: bob_stmt.user_id.clone(),
            root_generation: bob_stmt.root_generation,
            roster_seq: bob_stmt.roster_seq,
            prev_hash_hex: hex::encode(bob_stmt.prev_hash),
            statement_hash_hex: hex::encode(bob_hash),
            root_pk_b64: BASE64_STANDARD.encode(&bob_stmt.root_pk),
            issued_at: bob_stmt.issued_at,
            recorded_at: now,
            entries: vec![crate::client::DeviceRosterEntryDto::from_entry(&bob_entry)],
            signature_b64: BASE64_STANDARD.encode(bob_stmt.signature.as_bytes()),
            pq_signature_b64: None,
        };
        let bob_root_summary = AccountRootIdentitySummaryDto {
            user_id: "usr_bob".to_owned(),
            root_generation: 1,
            signature_algorithm: "ed25519".to_owned(),
            root_public_key_b64: BASE64_STANDARD.encode(bob_verifying_key.as_bytes()),
            pq_signing_pk_b64: None,
            current_roster_seq: 1,
            current_roster_hash_hex: Some(hex::encode(bob_hash)),
            created_at: now,
            updated_at: now,
        };
        let mut pins = IdentityPinsSnapshot::default();
        let x_b64 = BASE64_STANDARD.encode(bob_entry.public_key_x25519);
        let ml_b64 = BASE64_STANDARD.encode(&bob_entry.public_key_mlkem);
        let dpk_b64 = BASE64_STANDARD.encode(bob_entry.device_signing_pk);
        let good_dev = DirectoryDeviceView {
            device_id: "dev_bob_1",
            user_id: "usr_bob",
            status: "active",
            algorithm: "x25519-mlkem768",
            public_key_b64: &x_b64,
            public_key_mlkem768_b64: Some(&ml_b64),
            public_key_ed25519_b64: Some(&dpk_b64),
        };
        let (verified_devs, _) = verify_recipient_devices_against_roster(
            "http://127.0.0.1:8443",
            &bob_uid,
            &[good_dev],
            Some(&bob_root_summary),
            Some(&bob_stmt_dto),
            std::slice::from_ref(&bob_stmt_dto),
            Some(&bob_verifying_key),
            &mut pins,
            None,
            true,
            now,
        )
        .unwrap();
        assert_eq!(verified_devs.len(), 1);
        assert_eq!(verified_devs[0].device_id, "dev_bob_1");

        // Anti-stripping: omitting root_identity for already-pinned Bob MUST fail IDENTITY_KEY_MISMATCH!
        let strip_err = verify_recipient_devices_against_roster(
            "http://127.0.0.1:8443",
            &bob_uid,
            &[good_dev],
            None,
            None,
            &[],
            None,
            &mut pins,
            None,
            true,
            now,
        )
        .unwrap_err();
        assert!(strip_err.has_error_code(CODE_IDENTITY_KEY_MISMATCH));
    }

    #[test]
    fn unknown_wkek_epoch_status_fails_closed() {
        let ws_id = WorkspaceId::new("ws_status_check").unwrap();
        assert_eq!(
            validate_wkek_epoch_status(&ws_id, None).unwrap(),
            WKEK_EPOCH_STATUS_ACTIVE
        );
        assert_eq!(
            validate_wkek_epoch_status(&ws_id, Some(WKEK_EPOCH_STATUS_ACTIVE)).unwrap(),
            WKEK_EPOCH_STATUS_ACTIVE
        );
        assert_eq!(
            validate_wkek_epoch_status(&ws_id, Some(WKEK_EPOCH_STATUS_STALE)).unwrap(),
            WKEK_EPOCH_STATUS_STALE
        );
        for invalid in ["", "compromised", "Active", "STALE", "unknown"] {
            let err = validate_wkek_epoch_status(&ws_id, Some(invalid)).unwrap_err();
            assert_eq!(
                err.error_code(),
                Some(CODE_WKEK_COMMITMENT_INVALID),
                "expected WKEK_COMMITMENT_INVALID for wkek_epoch_status={invalid:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn phase2_missing_pinned_baseline_for_stale_key_chain_fails_closed() {
        let now = Utc::now();
        let ws_id = WorkspaceId::new("ws_11111111-2222-4333-8444-555555555556").unwrap();
        let crypto_ws = ws_id.to_crypto_id().unwrap();
        let dev_id = DeviceId::new("dev_alice_1").unwrap();
        let registry = PurgeRegistry::new();

        let hybrid_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let hybrid_pk = hybrid_kp.public_key().clone();
        let pubkey = RecipientDevicePublicKey::Hybrid(Box::new(hybrid_pk.clone()));
        let keypair_handle =
            registry.register_secret(UnlockedDeviceKeypair::Hybrid(Box::new(hybrid_kp)));

        let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dpk = dsk.verifying_key().unwrap();
        let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let rpk = rsk.verifying_key().unwrap();

        let auth_stmt = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_id.as_str().to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_alice".to_owned(),
                issued_at: now.timestamp(),
                members: vec![veil_crypto::WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rpk.as_bytes().to_vec(),
                }],
            },
            &rsk,
        )
        .unwrap();
        let auth_hash = hash_workspace_authority_statement(&auth_stmt).unwrap();

        let wkek1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let wkek2 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let wkek2_pk = PayloadKey::from_secret_buffer(wkek2.try_clone().unwrap()).unwrap();

        let rec_hash = compute_recipient_devices_hash(&[WkekRecipientDevice {
            user_id: "usr_alice".to_owned(),
            device_id: "dev_alice_1".to_owned(),
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *hybrid_pk.x25519.as_bytes(),
            public_key_mlkem768: hybrid_pk.ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: dpk,
        }])
        .unwrap();
        let kc1 = compute_wkek_key_commitment(
            &wkek1,
            ws_id.as_str(),
            1,
            &[0u8; 32],
            1,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let comm1 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 1,
                prev_commitment_hash: [0u8; 32],
                authority_seq: 1,
                authority_statement_hash: auth_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc1,
                issued_at: now.timestamp(),
                signer_user_id: "usr_alice".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_alice_1".to_owned()),
            },
            &dsk,
        )
        .unwrap();
        let comm1_hash = comm1.commitment_hash().unwrap();

        let kc2 = compute_wkek_key_commitment(
            &wkek2,
            ws_id.as_str(),
            2,
            &comm1_hash,
            1,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let comm2 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 2,
                prev_commitment_hash: comm1_hash,
                authority_seq: 1,
                authority_statement_hash: auth_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc2,
                issued_at: now.timestamp() + 10,
                signer_user_id: "usr_alice".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_alice_1".to_owned()),
            },
            &dsk,
        )
        .unwrap();
        let comm2_hash = comm2.commitment_hash().unwrap();

        let mut manifest = WorkspaceManifest::new(crypto_ws.clone(), "Team", 1, now, now).unwrap();
        let link = WrappedWorkspaceKeyLink::wrap(
            &wkek1,
            &wkek2,
            ws_id.as_str(),
            1,
            2,
            CipherSuite::Aes256Gcm,
        )
        .unwrap();
        manifest.record_wkek_link(link).unwrap();
        let manifest_bytes = EncryptedWorkspaceManifest::seal(
            &crypto_ws,
            &manifest,
            CipherSuite::Aes256Gcm,
            &wkek2_pk,
            WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap()
        .to_bytes()
        .unwrap();

        let env2 = input_to_wrapped_dto(
            ws_id.as_str(),
            wrap_workspace_key_for_server(
                &wkek2,
                ws_id.as_str(),
                "usr_alice",
                "dev_alice_1",
                CipherSuite::Aes256Gcm,
                2,
                &pubkey,
                true,
            )
            .unwrap(),
        );
        let warning = StaleRevokedSignerWarning {
            workspace_id: ws_id.as_str().to_owned(),
            wk_version: 2,
            signer_user_id: "usr_alice".to_owned(),
            signer_device_id: "dev_alice_1".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            revoked_at: Some(now.timestamp() + 20),
        };

        // Both `pinned_baseline_commitment` and `offline_pinned_baseline` are None -> MUST FAIL CLOSED!
        let prefetched_missing_baseline = PrefetchedWorkspaceEpoch {
            workspace_id: ws_id.clone(),
            mode: EpochVerificationMode::RotateWkekRecovery {
                confirm_revoked_signer: true,
            },
            retrieved: dummy_retrieved(ws_id.as_str(), 2, env2.clone(), WKEK_EPOCH_STATUS_STALE),
            signed_mode: true,
            verified_authority_chain: vec![auth_stmt.clone()],
            verified_authority_hashes: vec![auth_hash],
            genesis_wk_version: Some(1),
            head_commitment: Some(comm2.clone()),
            head_commitment_hash: Some(comm2_hash),
            genesis_commitment_hash: Some(comm1_hash),
            local_highest_wk_version: Some(1),
            pinned_baseline_commitment: None,
            offline_pinned_baseline: None,
            stale_revoked_signer_warning: Some(warning),
            manifest_bytes: Some(manifest_bytes),
            manifest_actual_blob_id: None,
            manifest_version_token: None,
            local_manifest_pin: None,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: IdentityPinsSnapshot::default(),
            workspace_pin_update: None,
            require_blob_commitments: false,
        };
        let err = verify_and_unwrap_prefetched_epoch(
            prefetched_missing_baseline,
            &dev_id,
            &keypair_handle,
            &registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap_err();
        assert_eq!(err.error_code(), Some(CODE_WKEK_COMMITMENT_INVALID));
        assert!(
            err.to_string()
                .contains("missing locally pinned baseline commitment"),
            "unexpected error: {err}"
        );

        // Also verify Phase 2 directly rejects unknown wkek_epoch_status fail-closed.
        let prefetched_bad_status = PrefetchedWorkspaceEpoch {
            workspace_id: ws_id.clone(),
            mode: EpochVerificationMode::ReadOnlyUnwrap,
            retrieved: dummy_retrieved(ws_id.as_str(), 2, env2, "compromised"),
            signed_mode: true,
            verified_authority_chain: vec![auth_stmt],
            verified_authority_hashes: vec![auth_hash],
            genesis_wk_version: Some(1),
            head_commitment: Some(comm2),
            head_commitment_hash: Some(comm2_hash),
            genesis_commitment_hash: Some(comm1_hash),
            local_highest_wk_version: None,
            pinned_baseline_commitment: None,
            offline_pinned_baseline: None,
            stale_revoked_signer_warning: None,
            manifest_bytes: None,
            manifest_actual_blob_id: None,
            manifest_version_token: None,
            local_manifest_pin: None,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: IdentityPinsSnapshot::default(),
            workspace_pin_update: None,
            require_blob_commitments: false,
        };
        let bad_status_err = verify_and_unwrap_prefetched_epoch(
            prefetched_bad_status,
            &dev_id,
            &keypair_handle,
            &registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap_err();
        assert_eq!(
            bad_status_err.error_code(),
            Some(CODE_WKEK_COMMITMENT_INVALID)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn r1_m4_active_write_requires_manifest_bytes_and_m5_strict_pq_rejects_classical_envelope() {
        let now = Utc::now();
        let ws_id = WorkspaceId::new("ws_11111111-2222-4333-8444-555555555557").unwrap();
        let dev_id = DeviceId::new("dev_alice_1").unwrap();
        let registry = PurgeRegistry::new();

        let hybrid_kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let hybrid_pk = hybrid_kp.public_key().clone();
        let hybrid_pubkey = RecipientDevicePublicKey::Hybrid(Box::new(hybrid_pk.clone()));
        let classical_pubkey = RecipientDevicePublicKey::Classical(hybrid_pk.x25519);
        let keypair_handle =
            registry.register_secret(UnlockedDeviceKeypair::Hybrid(Box::new(hybrid_kp)));

        let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dpk = dsk.verifying_key().unwrap();
        let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let rpk = rsk.verifying_key().unwrap();

        let auth_stmt = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_id.as_str().to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: "usr_alice".to_owned(),
                issued_at: now.timestamp(),
                members: vec![veil_crypto::WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rpk.as_bytes().to_vec(),
                }],
            },
            &rsk,
        )
        .unwrap();
        let auth_hash = hash_workspace_authority_statement(&auth_stmt).unwrap();
        let wkek1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let rec_hash = compute_recipient_devices_hash(&[WkekRecipientDevice {
            user_id: "usr_alice".to_owned(),
            device_id: "dev_alice_1".to_owned(),
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *hybrid_pk.x25519.as_bytes(),
            public_key_mlkem768: hybrid_pk.ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: dpk,
        }])
        .unwrap();
        let kc1 = compute_wkek_key_commitment(
            &wkek1,
            ws_id.as_str(),
            1,
            &[0u8; 32],
            1,
            &auth_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let comm1 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 1,
                prev_commitment_hash: [0u8; 32],
                authority_seq: 1,
                authority_statement_hash: auth_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc1,
                issued_at: now.timestamp(),
                signer_user_id: "usr_alice".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_alice_1".to_owned()),
            },
            &dsk,
        )
        .unwrap();
        let comm1_hash = comm1.commitment_hash().unwrap();

        // M-4: `ActiveWrite` in signed mode MUST fail closed when `manifest_bytes` is `None`.
        let pq_env = input_to_wrapped_dto(
            ws_id.as_str(),
            wrap_workspace_key_for_server(
                &wkek1,
                ws_id.as_str(),
                "usr_alice",
                "dev_alice_1",
                CipherSuite::Aes256Gcm,
                1,
                &hybrid_pubkey,
                true,
            )
            .unwrap(),
        );
        let prefetched_missing_manifest = PrefetchedWorkspaceEpoch {
            workspace_id: ws_id.clone(),
            mode: EpochVerificationMode::ActiveWrite { require_pq: false },
            retrieved: dummy_retrieved(ws_id.as_str(), 1, pq_env, WKEK_EPOCH_STATUS_ACTIVE),
            signed_mode: true,
            verified_authority_chain: vec![auth_stmt.clone()],
            verified_authority_hashes: vec![auth_hash],
            genesis_wk_version: Some(1),
            head_commitment: Some(comm1.clone()),
            head_commitment_hash: Some(comm1_hash),
            genesis_commitment_hash: Some(comm1_hash),
            local_highest_wk_version: None,
            pinned_baseline_commitment: None,
            offline_pinned_baseline: None,
            stale_revoked_signer_warning: None,
            manifest_bytes: None,
            manifest_actual_blob_id: None,
            manifest_version_token: None,
            local_manifest_pin: None,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: IdentityPinsSnapshot::default(),
            workspace_pin_update: None,
            require_blob_commitments: false,
        };
        let m4_err = verify_and_unwrap_prefetched_epoch(
            prefetched_missing_manifest,
            &dev_id,
            &keypair_handle,
            &registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap_err();
        assert_eq!(m4_err.error_code(), Some(CODE_WKEK_COMMITMENT_INVALID));

        // M-5: `StrictPqHybrid` commitment MUST reject a classical X25519 manifest envelope even
        // when `mode` does not set `require_pq = true`.
        let classical_env = input_to_wrapped_dto(
            ws_id.as_str(),
            wrap_workspace_key_for_server(
                &wkek1,
                ws_id.as_str(),
                "usr_alice",
                "dev_alice_1",
                CipherSuite::Aes256Gcm,
                1,
                &classical_pubkey,
                false,
            )
            .unwrap(),
        );
        let prefetched_classical_downgrade = PrefetchedWorkspaceEpoch {
            workspace_id: ws_id,
            mode: EpochVerificationMode::ReadOnlyUnwrap,
            retrieved: dummy_retrieved(
                "ws_11111111-2222-4333-8444-555555555557",
                1,
                classical_env,
                WKEK_EPOCH_STATUS_ACTIVE,
            ),
            signed_mode: true,
            verified_authority_chain: vec![auth_stmt],
            verified_authority_hashes: vec![auth_hash],
            genesis_wk_version: Some(1),
            head_commitment: Some(comm1),
            head_commitment_hash: Some(comm1_hash),
            genesis_commitment_hash: Some(comm1_hash),
            local_highest_wk_version: None,
            pinned_baseline_commitment: None,
            offline_pinned_baseline: None,
            stale_revoked_signer_warning: None,
            manifest_bytes: None,
            manifest_actual_blob_id: None,
            manifest_version_token: None,
            local_manifest_pin: None,
            prefetched_manifest_signer_roster: None,
            staged_identity_pins: IdentityPinsSnapshot::default(),
            workspace_pin_update: None,
            require_blob_commitments: false,
        };
        let m5_err = verify_and_unwrap_prefetched_epoch(
            prefetched_classical_downgrade,
            &dev_id,
            &keypair_handle,
            &registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap_err();
        assert_eq!(m5_err.error_code(), Some(CODE_PQ_HYBRID_KEM_REQUIRED));
    }
}
