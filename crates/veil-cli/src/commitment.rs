//! Centralized client-side `BlobFreshnessCommitment` verification, signing, and monotonic
//! local pin management (ADR-005 §3.5.3).
//!
//! Shared directly by both `veil-cli` and `veil-desktop` while keeping `crates/veil-storage/`
//! 100% crypto-free.
//!
//! # Two-Layer Architecture
//! - **Layer A (100% synchronous, zero `.await`, zero disk I/O):**
//!   [`extract_and_cross_check_blob_commitment`], [`verify_fetched_blob_commitment_sync`],
//!   [`verify_opened_manifest_commitment_sync`], [`build_signed_blob_commitment`], and
//!   [`persist_resource_commitment_pin`]. Safe for `verification_gate.rs` Phase 2 and Desktop
//!   zero-await secret critical sections (`spawn_blocking` for pin persistence).
//! - **Layer B (async convenience wrappers):**
//!   [`prefetch_commitment_verification_inputs`], [`verify_fetched_blob_commitment`],
//!   [`verify_opened_manifest_commitment`], and [`resolve_caller_commitment_signer_coords`].

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use sha2::{Digest as _, Sha256};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId, is_workspace_manifest_resource_id};
use veil_crypto::{
    BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION, DeviceRosterStatement, ED25519_SIGNATURE_LEN,
    Ed25519Signature, RosterDeviceStatus, SharedSecretHandle, SignedBlobFreshnessCommitment,
    SigningAlgorithm, UnsignedBlobFreshnessCommitment, WkekEpochCommitment, WorkspaceAuthorityRole,
    constant_time_eq_bytes, constant_time_eq_digest, verify_blob_freshness_commitment,
    verify_device_roster_chain, verify_wkek_epoch_commitment,
};

use crate::client::{
    CommitResourceBlobResponseDto, CreateResourceEnvelopesResponseDto,
    KeyEnvelopeAccessResponseDto, KeyRotateResponseDto, VeilApiClient,
};
use crate::envelope_codec::WORKSPACE_MANIFEST_RESOURCE_ID;
use crate::error::{
    CliError, ERR_BLOB_ROLLBACK_DETECTED, ERR_DEVICE_ROSTER_UNVERIFIED,
    ERR_MANIFEST_ROLLBACK_DETECTED, ERR_WORKSPACE_AUTHORITY_INVALID,
};
use crate::identity_pins::{DirectoryDeviceView, IdentityPinStore};
use crate::keystore::UnlockedDeviceKeypair;
use crate::session::{LocalSession, SessionStore};
use crate::verification_gate::{
    VerifiedWorkspaceAuthorityChain, fetch_and_verify_workspace_authority,
    update_authority_pin_fields, verify_recipient_devices_against_roster,
};
use crate::workspace_state::{
    LocalWorkspaceStateV2, ResourceCommitmentPinV2, WorkspaceStateStore,
    merge_single_resource_commitment_pin,
};

/// Parsed, structurally complete `BlobFreshnessCommitment` wire fields extracted from a
/// [`KeyEnvelopeAccessResponseDto`] after cross-checking against signed `CapabilityClaims`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedBlobCommitment {
    /// Decoded 32-byte SHA-256 of the expected ciphertext blob.
    pub current_blob_sha256: [u8; 32],
    /// Lowercase 64-char hex representation of `current_blob_sha256`.
    pub current_blob_sha256_hex: String,
    /// Decoded 32-byte SHA-256 of the previous ciphertext blob (`[0u8; 32]` on rev 1 or backfill).
    pub prev_blob_sha256: [u8; 32],
    /// Committed monotonic resource revision (`>= 1`).
    pub current_revision: u64,
    /// Commitment signature algorithm (`Ed25519` in Phase 1).
    pub signature_algorithm: SigningAlgorithm,
    /// Referenced `WorkspaceAuthorityStatement.authority_seq` (`>= 1`).
    pub authority_seq: u64,
    /// Signer user ID.
    pub signer_user_id: String,
    /// Signer account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Signer device roster sequence (`>= 1`).
    pub signer_roster_seq: u64,
    /// Signer device ID.
    pub signer_device_id: String,
    /// 64-byte Ed25519 signature over canonical `BlobFreshnessCommitment` transcript.
    pub signature: Ed25519Signature,
    /// Optional Phase-2 ML-DSA-65 signature (`None` in Phase 1).
    pub pq_signature: Option<Vec<u8>>,
}

/// Result of [`verify_fetched_blob_commitment_sync`] / [`verify_fetched_blob_commitment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBlobCommitmentOutcome {
    /// Lowercase 64-char hex SHA-256 of the verified fetched ciphertext bytes.
    pub blob_sha256_hex: String,
    /// Server-committed revision (`Some(rev)` when committed; `None` on legacy uncommitted read).
    pub expected_server_revision: Option<u64>,
    /// Server-committed `authority_seq` (`Some(seq)` when committed; `None` on legacy uncommitted read).
    pub commitment_authority_seq: Option<u64>,
    /// Verified monotonic per-resource pin (`Some` when committed; `None` on legacy uncommitted read).
    pub verified_commitment_pin: Option<ResourceCommitmentPinV2>,
}

/// Prefetched network inputs needed for synchronous [`verify_fetched_blob_commitment_sync`].
#[derive(Debug, Clone, Default)]
pub struct PrefetchedBlobVerificationInputs {
    /// Verified `WorkspaceAuthorityStatement` chain (`Some` when response carries a commitment).
    pub authority_chain: Option<VerifiedWorkspaceAuthorityChain>,
    /// Historical device roster statements for `commitment_signer_user_id` (`Some` when committed).
    pub signer_roster_statements: Option<Vec<DeviceRosterStatement>>,
}

/// Verified caller coordinates required to sign a `BlobFreshnessCommitment` on write/create/rotate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerCommitmentSignerCoords {
    /// Latest verified `WorkspaceAuthorityStatement.authority_seq` (`>= 1`).
    pub authority_seq: u64,
    /// Caller's verified account root generation (`>= 1`).
    pub signer_root_generation: u64,
    /// Caller's verified active device roster sequence (`>= 1`).
    pub signer_roster_seq: u64,
}

#[inline]
fn storage_rollback_code(is_manifest: bool) -> &'static str {
    if is_manifest {
        ERR_MANIFEST_ROLLBACK_DETECTED
    } else {
        ERR_BLOB_ROLLBACK_DETECTED
    }
}

fn decode_hex_32(raw: &str, error_code: &'static str, field: &str) -> Result<[u8; 32], CliError> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CliError::security_code(
            error_code,
            format!("{field} must be 64-character lowercase hex"),
        ));
    }
    let bytes = hex::decode(raw).map_err(|_| {
        CliError::security_code(error_code, format!("{field} is not valid hexadecimal"))
    })?;
    bytes.try_into().map_err(|_| {
        CliError::security_code(error_code, format!("{field} must decode to 32 bytes"))
    })
}

/// Computes the lowercase 64-character hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex_lowercase(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Computes the raw 32-byte SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Layer A (sync, zero `.await`, zero disk I/O): validates top-level response fields against the
/// server-signed `CapabilityClaims` and extracts all commitment wire fields if committed.
#[allow(clippy::too_many_lines)]
pub fn extract_and_cross_check_blob_commitment(
    retrieved: &KeyEnvelopeAccessResponseDto,
) -> Result<Option<ExtractedBlobCommitment>, CliError> {
    retrieved.verify_capability_freshness_consistency()?;
    if !retrieved.has_any_blob_commitment_field() {
        return Ok(None);
    }

    let is_manifest = is_workspace_manifest_resource_id(&retrieved.resource_id);
    let rollback_code = storage_rollback_code(is_manifest);

    let current_sha_hex = retrieved
        .current_blob_sha256_hex
        .as_deref()
        .ok_or_else(|| CliError::security_code(rollback_code, "missing current_blob_sha256_hex"))?;
    let prev_sha_hex = retrieved
        .prev_blob_sha256_hex
        .as_deref()
        .ok_or_else(|| CliError::security_code(rollback_code, "missing prev_blob_sha256_hex"))?;
    let current_revision = retrieved
        .current_revision
        .ok_or_else(|| CliError::security_code(rollback_code, "missing current_revision"))?;
    if current_revision == 0 {
        return Err(CliError::security_code(
            rollback_code,
            "current_revision must be >= 1",
        ));
    }

    let current_blob_sha256 =
        decode_hex_32(current_sha_hex, rollback_code, "current_blob_sha256_hex")?;
    let prev_blob_sha256 = decode_hex_32(prev_sha_hex, rollback_code, "prev_blob_sha256_hex")?;

    let raw_sig_alg = retrieved
        .commitment_signature_algorithm
        .as_deref()
        .ok_or_else(|| {
            CliError::security_code(rollback_code, "missing commitment_signature_algorithm")
        })?;
    let signature_algorithm = SigningAlgorithm::from_str_name(raw_sig_alg).map_err(|err| {
        CliError::security_code(
            rollback_code,
            format!("invalid commitment_signature_algorithm `{raw_sig_alg}`: {err}"),
        )
    })?;
    let authority_seq = retrieved.commitment_authority_seq.ok_or_else(|| {
        CliError::security_code(rollback_code, "missing commitment_authority_seq")
    })?;
    let signer_user_id = retrieved
        .commitment_signer_user_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::security_code(rollback_code, "missing or empty commitment_signer_user_id")
        })?
        .to_owned();
    let signer_root_generation = retrieved.commitment_signer_root_generation.ok_or_else(|| {
        CliError::security_code(rollback_code, "missing commitment_signer_root_generation")
    })?;
    let signer_roster_seq = retrieved.commitment_signer_roster_seq.ok_or_else(|| {
        CliError::security_code(rollback_code, "missing commitment_signer_roster_seq")
    })?;
    let signer_device_id = retrieved
        .commitment_signer_device_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::security_code(
                rollback_code,
                "missing or empty commitment_signer_device_id",
            )
        })?
        .to_owned();
    if authority_seq == 0 || signer_root_generation == 0 || signer_roster_seq == 0 {
        return Err(CliError::security_code(
            rollback_code,
            "commitment authority_seq, signer_root_generation, and signer_roster_seq must all be >= 1",
        ));
    }

    let raw_sig_b64 = retrieved
        .commitment_signature_b64
        .as_deref()
        .ok_or_else(|| {
            CliError::security_code(rollback_code, "missing commitment_signature_b64")
        })?;
    let sig_bytes = BASE64_STANDARD.decode(raw_sig_b64.trim()).map_err(|_| {
        CliError::security_code(
            rollback_code,
            "commitment_signature_b64 is not valid Base64",
        )
    })?;
    let sig_arr: [u8; ED25519_SIGNATURE_LEN] = sig_bytes.try_into().map_err(|_| {
        CliError::security_code(
            rollback_code,
            format!("commitment_signature_b64 must decode to {ED25519_SIGNATURE_LEN} bytes"),
        )
    })?;
    let signature = Ed25519Signature::from_bytes(sig_arr);

    let pq_signature = retrieved
        .commitment_pq_signature_b64
        .as_deref()
        .map(|b64| {
            BASE64_STANDARD.decode(b64.trim()).map_err(|_| {
                CliError::security_code(
                    rollback_code,
                    "commitment_pq_signature_b64 is not valid Base64",
                )
            })
        })
        .transpose()?;

    Ok(Some(ExtractedBlobCommitment {
        current_blob_sha256,
        current_blob_sha256_hex: current_sha_hex.to_owned(),
        prev_blob_sha256,
        current_revision,
        signature_algorithm,
        authority_seq,
        signer_user_id,
        signer_root_generation,
        signer_roster_seq,
        signer_device_id,
        signature,
        pq_signature,
    }))
}

/// Layer A (sync, zero `.await`, zero disk I/O): enforces ALL ADR-005 §3.5.3 fetched-blob
/// freshness, anti-replay, single-step fork, writer role, historical signer roster, and strict
/// Ed25519 `BlobFreshnessCommitment` invariants **STRICTLY BEFORE** ciphertext decryption.
///
/// # Security Contract for `verified_wkek_commitment`
/// Callers MUST ONLY pass `Some(&comm)` from a `verification_gate.rs`-verified
/// [`WkekEpochCommitment`] (`PrefetchedWorkspaceEpoch::head_commitment` /
/// `VerifiedUnlockedWorkspaceEpoch::head_commitment`), and MUST NEVER decode untrusted
/// `retrieved.wkek_commitment` directly. Callers without a verified epoch commitment MUST pass
/// `None` (which fails closed on unauthenticated manifest key-version bumps).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn verify_fetched_blob_commitment_sync(
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    fetched_bytes: &[u8],
    expected_blob_id: &str,
    actual_blob_id: &str,
    retrieved: &KeyEnvelopeAccessResponseDto,
    local_pin: Option<&ResourceCommitmentPinV2>,
    local_highest_wk_version: Option<u32>,
    authority_chain: Option<&VerifiedWorkspaceAuthorityChain>,
    signer_roster_statements: Option<&[DeviceRosterStatement]>,
    verified_wkek_commitment: Option<&WkekEpochCommitment>,
    require_owner_or_admin_for_manifest_kv_bump: bool,
    require_blob_commitments: bool,
) -> Result<VerifiedBlobCommitmentOutcome, CliError> {
    let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
    let rollback_code = storage_rollback_code(is_manifest);

    // 0. [M-8] Enforce response identity & pre-decryption key_version non-regression.
    if retrieved.workspace_id != workspace_id.as_str()
        || retrieved.resource_id != resource_id.as_str()
    {
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "retrieved response ({}, {}) does not match expected ({}, {})",
                retrieved.workspace_id,
                retrieved.resource_id,
                workspace_id.as_str(),
                resource_id.as_str()
            ),
        ));
    }
    if let Some(pin_kv) = local_pin.and_then(|p| p.last_key_version)
        && retrieved.current_key_version < pin_kv
    {
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "resource `{}` key_version regressed ({} < locally pinned v{pin_kv}) in workspace `{}`",
                resource_id.as_str(),
                retrieved.current_key_version,
                workspace_id.as_str()
            ),
        ));
    }

    // 1. Always enforce actual_blob_id == expected_blob_id == retrieved.current_blob_id.
    if actual_blob_id.is_empty()
        || expected_blob_id.is_empty()
        || actual_blob_id != expected_blob_id
        || retrieved.current_blob_id != expected_blob_id
    {
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "fetched blob id `{actual_blob_id}` does not match expected blob id `{expected_blob_id}` (server `{}`)",
                retrieved.current_blob_id
            ),
        ));
    }

    // 2. Always compute SHA-256 of the fetched ciphertext bytes.
    let actual_sha256 = sha256_bytes(fetched_bytes);
    let actual_sha256_hex = hex::encode(actual_sha256);

    // 3. Cross-check CapabilityClaims <-> KeyEnvelopeAccessResponseDto and extract commitment.
    let extracted = extract_and_cross_check_blob_commitment(retrieved)?;

    // 4. Uncommitted legacy read case.
    let Some(comm) = extracted else {
        // [H-6] Phase 3 client-side enforcement: fail closed on uncommitted reads even for
        // unpinned resources whenever `require_blob_commitments` is active.
        if require_blob_commitments {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "server omitted required BlobFreshnessCommitment for resource `{}` in workspace `{}` (require_blob_commitments is enabled)",
                    resource_id.as_str(),
                    workspace_id.as_str()
                ),
            ));
        }
        // Committed-to-uncommitted downgrade rejection (ADR-005 §3.5.3).
        if local_pin.is_some_and(|p| p.last_commitment_authority_seq.is_some()) {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "server stripped BlobFreshnessCommitment for previously committed resource `{}` in workspace `{}`",
                    resource_id.as_str(),
                    workspace_id.as_str()
                ),
            ));
        }
        if is_manifest
            && let Some(wk) = local_highest_wk_version
            && retrieved.current_key_version < wk
        {
            return Err(CliError::security_code(
                ERR_MANIFEST_ROLLBACK_DETECTED,
                format!(
                    "manifest key_version regressed ({} < locally pinned workspace highest_wk_version {wk}) in workspace `{}`",
                    retrieved.current_key_version,
                    workspace_id.as_str()
                ),
            ));
        }
        return Ok(VerifiedBlobCommitmentOutcome {
            blob_sha256_hex: actual_sha256_hex,
            expected_server_revision: None,
            commitment_authority_seq: None,
            verified_commitment_pin: None,
        });
    };

    // 5. Constant-time SHA-256 verification BEFORE decryption.
    if !constant_time_eq_digest(&actual_sha256, &comm.current_blob_sha256) {
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "blind-storage ciphertext SHA-256 mismatch for resource `{}` (possible stale replay or tampering)",
                resource_id.as_str()
            ),
        ));
    }

    // 6. Local monotonic pin checks: non-regression, same-revision equivocation, single-step fork.
    if let Some(pin) = local_pin {
        if comm.current_revision < pin.highest_revision {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "resource `{}` revision regressed ({} < pinned {})",
                    resource_id.as_str(),
                    comm.current_revision,
                    pin.highest_revision
                ),
            ));
        }
        let pin_sha = decode_hex_32(
            &pin.last_blob_sha256_hex,
            rollback_code,
            "local_pin.last_blob_sha256_hex",
        )?;
        if comm.current_revision == pin.highest_revision {
            if !constant_time_eq_digest(&comm.current_blob_sha256, &pin_sha) {
                return Err(CliError::security_code(
                    rollback_code,
                    format!(
                        "same-revision equivocation detected for resource `{}` at revision {}",
                        resource_id.as_str(),
                        comm.current_revision
                    ),
                ));
            }
        } else {
            // Unconditionally reject all-zero `prev_blob_sha256` on an already-committed resource
            // for BOTH single-step (+1) and multi-step (>= +2) revision advances.
            let prev_is_zero = constant_time_eq_digest(&comm.prev_blob_sha256, &[0u8; 32]);
            if pin.last_commitment_authority_seq.is_some() && prev_is_zero {
                return Err(CliError::security_code(
                    rollback_code,
                    format!(
                        "resource `{}` commitment at revision {} used all-zero prev_blob_sha256 after already being committed (pinned revision {})",
                        resource_id.as_str(),
                        comm.current_revision,
                        pin.highest_revision
                    ),
                ));
            }
            if comm.current_revision == pin.highest_revision.saturating_add(1) {
                // Single-step fork detection: permit prev == [0u8; 32] ONLY on one-time legacy
                // backfill when the previous local pin was an uncommitted pre-ADR-005 manifest.
                let is_one_time_legacy_backfill =
                    pin.last_commitment_authority_seq.is_none() && prev_is_zero;
                if !is_one_time_legacy_backfill
                    && !constant_time_eq_digest(&comm.prev_blob_sha256, &pin_sha)
                {
                    return Err(CliError::security_code(
                        rollback_code,
                        format!(
                            "single-step fork detected for resource `{}` advancing {} -> {} (prev_blob_sha256 does not chain from locally pinned digest)",
                            resource_id.as_str(),
                            pin.highest_revision,
                            comm.current_revision
                        ),
                    ));
                }
            }
        }
        if let Some(pin_auth_seq) = pin.last_commitment_authority_seq
            && comm.authority_seq < pin_auth_seq
        {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "commitment authority_seq regressed ({} < pinned {}) for resource `{}`",
                    comm.authority_seq,
                    pin_auth_seq,
                    resource_id.as_str()
                ),
            ));
        }
        if let Some(pin_kv) = pin.last_key_version
            && retrieved.current_key_version < pin_kv
        {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "resource `{}` key_version regressed ({} < pinned {})",
                    resource_id.as_str(),
                    retrieved.current_key_version,
                    pin_kv
                ),
            ));
        }
    }
    if is_manifest
        && let Some(wk) = local_highest_wk_version
        && retrieved.current_key_version < wk
    {
        return Err(CliError::security_code(
            ERR_MANIFEST_ROLLBACK_DETECTED,
            format!(
                "manifest key_version regressed ({} < locally pinned workspace highest_wk_version {wk}) in workspace `{}`",
                retrieved.current_key_version,
                workspace_id.as_str()
            ),
        ));
    }

    // 7. Workspace authority chain & writer role verification (blocks Viewer collusion & Editor manifest KV bump).
    let Some(chain) = authority_chain.filter(|c| !c.statements.is_empty()) else {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "missing verified WorkspaceAuthorityStatement chain for BlobFreshnessCommitment on workspace `{}`",
                workspace_id.as_str()
            ),
        ));
    };
    let latest_authority_seq = chain.statements.len() as u64;
    if comm.authority_seq == 0 || comm.authority_seq > latest_authority_seq {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "commitment authority_seq {} is outside verified authority chain range 1..={latest_authority_seq}",
                comm.authority_seq
            ),
        ));
    }
    let auth_idx = usize::try_from(comm.authority_seq - 1).map_err(|_| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            "commitment authority_seq index overflow",
        )
    })?;
    let auth_stmt = chain.statements.get(auth_idx).ok_or_else(|| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "missing WorkspaceAuthorityStatement at authority_seq {}",
                comm.authority_seq
            ),
        )
    })?;
    let signer_member = auth_stmt
        .members
        .iter()
        .find(|m| m.user_id == comm.signer_user_id)
        .ok_or_else(|| {
            CliError::security_code(
                ERR_BLOB_ROLLBACK_DETECTED,
                format!(
                    "commitment signer `{}` is not a member in WorkspaceAuthorityStatement[{}]",
                    comm.signer_user_id, comm.authority_seq
                ),
            )
        })?;

    if !matches!(
        signer_member.role,
        WorkspaceAuthorityRole::Editor
            | WorkspaceAuthorityRole::Admin
            | WorkspaceAuthorityRole::Owner
    ) {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "commitment signer `{}` holds non-write role {:?} at authority_seq {} (Viewer cannot sign blob commitments)",
                comm.signer_user_id, signer_member.role, comm.authority_seq
            ),
        ));
    }

    let prev_manifest_kv = match (
        local_pin.and_then(|p| p.last_key_version),
        local_highest_wk_version,
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let has_verified_wkek_commitment = verified_wkek_commitment.is_some_and(|wc| {
        if wc.workspace_id != workspace_id.as_str()
            || wc.wk_version != retrieved.current_key_version
        {
            return false;
        }
        if wc.authority_seq == 0 || wc.authority_seq > latest_authority_seq {
            return false;
        }
        if (wc.signer_roster_seq == 0) != wc.signer_device_id.is_none() {
            return false;
        }
        let Ok(wc_auth_idx) = usize::try_from(wc.authority_seq - 1) else {
            return false;
        };
        let Some(wc_auth_hash) = chain.hashes.get(wc_auth_idx) else {
            return false;
        };
        if !constant_time_eq_digest(&wc.authority_statement_hash, wc_auth_hash) {
            return false;
        }
        let Some(wc_auth_stmt) = chain.statements.get(wc_auth_idx) else {
            return false;
        };
        let Some(wc_signer_member) = wc_auth_stmt
            .members
            .iter()
            .find(|m| m.user_id == wc.signer_user_id)
        else {
            return false;
        };
        if !matches!(
            wc_signer_member.role,
            WorkspaceAuthorityRole::Admin | WorkspaceAuthorityRole::Owner
        ) {
            return false;
        }
        if wc.signer_roster_seq == 0 {
            let Ok(wc_signer_rpk) = wc_signer_member.verifying_key() else {
                return false;
            };
            if verify_wkek_epoch_commitment(wc, &wc_signer_rpk).is_err() {
                return false;
            }
        }
        true
    });
    if is_manifest
        && let Some(wc) = verified_wkek_commitment
        && wc.workspace_id == workspace_id.as_str()
        && wc.wk_version == retrieved.current_key_version
        && wc.authority_seq >= 1
        && wc.authority_seq <= latest_authority_seq
        && comm.authority_seq < wc.authority_seq
    {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "manifest commitment authority_seq {} precedes WKEK v{} epoch commitment authority_seq {} in workspace `{}`",
                comm.authority_seq,
                wc.wk_version,
                wc.authority_seq,
                workspace_id.as_str()
            ),
        ));
    }
    let is_manifest_kv_bump = is_manifest
        && (require_owner_or_admin_for_manifest_kv_bump
            || (prev_manifest_kv.is_some_and(|kv| retrieved.current_key_version > kv)
                && (local_pin.is_some_and(|pin| {
                    comm.current_revision == pin.highest_revision.saturating_add(1)
                }) || !has_verified_wkek_commitment))
            || (prev_manifest_kv.is_none()
                && retrieved.current_key_version > 1
                && !has_verified_wkek_commitment));
    if is_manifest_kv_bump
        && !matches!(
            signer_member.role,
            WorkspaceAuthorityRole::Admin | WorkspaceAuthorityRole::Owner
        )
    {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "manifest key-version bump to v{} signed by `{}` with role {:?} (Owner or Admin required at authority_seq {})",
                retrieved.current_key_version,
                comm.signer_user_id,
                signer_member.role,
                comm.authority_seq
            ),
        ));
    }

    // 8. Active OR tombstoned revoked signer device verification via historical signer roster
    //    anchored strictly in `WorkspaceAuthorityStatement[authority_seq].member_root_pk`.
    let authority_rpk = signer_member.verifying_key().map_err(|err| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!("invalid signer root verifying key in authority statement: {err}"),
        )
    })?;
    let all_roster_stmts = signer_roster_statements.ok_or_else(|| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "missing historical signer device roster for `{}`",
                comm.signer_user_id
            ),
        )
    })?;
    let mut gen_stmts: Vec<DeviceRosterStatement> = all_roster_stmts
        .iter()
        .filter(|s| s.root_generation == comm.signer_root_generation)
        .cloned()
        .collect();
    gen_stmts.sort_by_key(|s| s.roster_seq);
    if gen_stmts.is_empty() {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "no historical roster statements found for signer `{}` root_generation {}",
                comm.signer_user_id, comm.signer_root_generation
            ),
        ));
    }
    if gen_stmts[0].user_id != comm.signer_user_id {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "historical signer roster user_id `{}` does not match commitment signer `{}`",
                gen_stmts[0].user_id, comm.signer_user_id
            ),
        ));
    }
    verify_device_roster_chain(&gen_stmts).map_err(|err| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "historical signer device roster chain verification failed for `{}`: {err}",
                comm.signer_user_id
            ),
        )
    })?;
    let roster_root_pk: [u8; 32] = gen_stmts[0].root_pk.as_slice().try_into().map_err(|_| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "historical signer roster root_pk for `{}` is not 32 bytes",
                comm.signer_user_id
            ),
        )
    })?;
    if !constant_time_eq_digest(&roster_root_pk, authority_rpk.as_bytes()) {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "historical signer roster root_pk for `{}` does not match WorkspaceAuthorityStatement[{}]",
                comm.signer_user_id, comm.authority_seq
            ),
        ));
    }
    let roster_len = gen_stmts.len() as u64;
    if comm.signer_roster_seq == 0 || comm.signer_roster_seq > roster_len {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "commitment signer_roster_seq {} out of verified range 1..={roster_len} for `{}`",
                comm.signer_roster_seq, comm.signer_user_id
            ),
        ));
    }
    let roster_idx = usize::try_from(comm.signer_roster_seq - 1).map_err(|_| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            "commitment signer_roster_seq index overflow",
        )
    })?;
    let stmt_at_signing = gen_stmts.get(roster_idx).ok_or_else(|| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "missing historical roster statement at seq {} for `{}`",
                comm.signer_roster_seq, comm.signer_user_id
            ),
        )
    })?;
    let entry_at_signing = stmt_at_signing
        .entries
        .iter()
        .find(|d| d.device_id == comm.signer_device_id)
        .ok_or_else(|| {
            CliError::security_code(
                ERR_BLOB_ROLLBACK_DETECTED,
                format!(
                    "signer device `{}` not present in historical roster seq {} for `{}`",
                    comm.signer_device_id, comm.signer_roster_seq, comm.signer_user_id
                ),
            )
        })?;
    if entry_at_signing.status != RosterDeviceStatus::Active {
        return Err(CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "signer device `{}` was not Active (status {:?}) at roster_seq {} for `{}`",
                comm.signer_device_id,
                entry_at_signing.status,
                comm.signer_roster_seq,
                comm.signer_user_id
            ),
        ));
    }
    let signer_dpk = entry_at_signing.device_verifying_key().map_err(|err| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "invalid signer device verifying key for `{}`: {err}",
                comm.signer_device_id
            ),
        )
    })?;

    // 9. Strict Ed25519 signature verification (`verify_strict`) over canonical transcript.
    let signed_commitment = SignedBlobFreshnessCommitment {
        format_version: BLOB_FRESHNESS_COMMITMENT_FORMAT_VERSION,
        signature_algorithm: comm.signature_algorithm,
        workspace_id: workspace_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        key_version: retrieved.current_key_version,
        revision: comm.current_revision,
        blob_id: expected_blob_id.to_owned(),
        blob_sha256: comm.current_blob_sha256,
        prev_blob_sha256: comm.prev_blob_sha256,
        authority_seq: comm.authority_seq,
        signer_user_id: comm.signer_user_id,
        signer_root_generation: comm.signer_root_generation,
        signer_roster_seq: comm.signer_roster_seq,
        signer_device_id: comm.signer_device_id,
        signature: comm.signature,
        pq_signature: comm.pq_signature,
    };
    verify_blob_freshness_commitment(&signed_commitment, &signer_dpk).map_err(|err| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "BlobFreshnessCommitment cryptographic verification failed for resource `{}`: {err}",
                resource_id.as_str()
            ),
        )
    })?;

    Ok(VerifiedBlobCommitmentOutcome {
        blob_sha256_hex: actual_sha256_hex,
        expected_server_revision: Some(comm.current_revision),
        commitment_authority_seq: Some(comm.authority_seq),
        verified_commitment_pin: Some(ResourceCommitmentPinV2 {
            highest_revision: comm.current_revision,
            last_blob_sha256_hex: comm.current_blob_sha256_hex,
            last_commitment_authority_seq: Some(comm.authority_seq),
            last_key_version: Some(retrieved.current_key_version),
        }),
    })
}

/// Layer A (sync, zero `.await`, zero disk I/O): enforces ADR-005 §3.5.3 opened manifest
/// revision and same-revision ciphertext hash invariants IMMEDIATELY AFTER
/// `EncryptedWorkspaceManifest::open`.
///
/// - When `expected_server_revision` is `Some(expected_rev)`: enforces `manifest_revision == expected_rev`.
/// - When `expected_server_revision` is `None`: permits pre-ADR-005 uncommitted `rev > 1` manifests
///   to open & backfill cleanly while STILL enforcing `manifest_revision >= local_pin.highest_revision`
///   and same-revision ciphertext SHA-256 equality!
pub fn verify_opened_manifest_commitment_sync(
    workspace_id: &WorkspaceId,
    manifest_revision: u64,
    expected_server_revision: Option<u64>,
    ciphertext_sha256_hex: &str,
    commitment_authority_seq: Option<u64>,
    current_key_version: Option<u32>,
    local_pin: Option<&ResourceCommitmentPinV2>,
) -> Result<ResourceCommitmentPinV2, CliError> {
    if manifest_revision == 0 {
        return Err(CliError::security_code(
            ERR_MANIFEST_ROLLBACK_DETECTED,
            format!(
                "opened WorkspaceManifest for workspace `{}` has invalid revision 0",
                workspace_id.as_str()
            ),
        ));
    }
    let ciphertext_sha = decode_hex_32(
        ciphertext_sha256_hex,
        ERR_MANIFEST_ROLLBACK_DETECTED,
        "manifest ciphertext_sha256_hex",
    )?;

    if let Some(expected_rev) = expected_server_revision
        && manifest_revision != expected_rev
    {
        return Err(CliError::security_code(
            ERR_MANIFEST_ROLLBACK_DETECTED,
            format!(
                "opened WorkspaceManifest revision {manifest_revision} does not match committed server revision {expected_rev} in workspace `{}`",
                workspace_id.as_str()
            ),
        ));
    }

    if let Some(pin) = local_pin {
        if manifest_revision < pin.highest_revision {
            return Err(CliError::security_code(
                ERR_MANIFEST_ROLLBACK_DETECTED,
                format!(
                    "opened WorkspaceManifest revision {manifest_revision} regressed below locally pinned revision {} in workspace `{}`",
                    pin.highest_revision,
                    workspace_id.as_str()
                ),
            ));
        }
        if manifest_revision == pin.highest_revision {
            let pin_sha = decode_hex_32(
                &pin.last_blob_sha256_hex,
                ERR_MANIFEST_ROLLBACK_DETECTED,
                "local manifest pin sha256",
            )?;
            if !constant_time_eq_digest(&ciphertext_sha, &pin_sha) {
                return Err(CliError::security_code(
                    ERR_MANIFEST_ROLLBACK_DETECTED,
                    format!(
                        "opened WorkspaceManifest same-revision equivocation at revision {manifest_revision} in workspace `{}`",
                        workspace_id.as_str()
                    ),
                ));
            }
        }
        if let Some(old_auth) = pin.last_commitment_authority_seq {
            match commitment_authority_seq {
                None => {
                    return Err(CliError::security_code(
                        ERR_MANIFEST_ROLLBACK_DETECTED,
                        format!(
                            "opened WorkspaceManifest stripped commitment authority_seq (pinned {old_auth}) in workspace `{}`",
                            workspace_id.as_str()
                        ),
                    ));
                }
                Some(new_auth) if new_auth < old_auth => {
                    return Err(CliError::security_code(
                        ERR_MANIFEST_ROLLBACK_DETECTED,
                        format!(
                            "opened WorkspaceManifest authority_seq regressed ({new_auth} < pinned {old_auth}) in workspace `{}`",
                            workspace_id.as_str()
                        ),
                    ));
                }
                Some(_) => {}
            }
        }
        if let (Some(old_kv), Some(new_kv)) = (pin.last_key_version, current_key_version)
            && new_kv < old_kv
        {
            return Err(CliError::security_code(
                ERR_MANIFEST_ROLLBACK_DETECTED,
                format!(
                    "opened WorkspaceManifest key_version regressed ({new_kv} < pinned {old_kv}) in workspace `{}`",
                    workspace_id.as_str()
                ),
            ));
        }
    }

    Ok(ResourceCommitmentPinV2 {
        highest_revision: manifest_revision,
        last_blob_sha256_hex: ciphertext_sha256_hex.to_owned(),
        last_commitment_authority_seq: commitment_authority_seq,
        last_key_version: current_key_version,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn verify_echoed_blob_commitment_fields(
    op_label: &str,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    resp_workspace_id: &str,
    resp_resource_id: &str,
    resp_blob_id: &str,
    resp_key_version: u32,
    resp_revision: Option<u64>,
    resp_blob_sha256_hex: Option<&str>,
    resp_prev_blob_sha256_hex: Option<&str>,
    resp_sig_alg: Option<&str>,
    resp_authority_seq: Option<u64>,
    resp_signer_user_id: Option<&str>,
    resp_signer_root_generation: Option<u64>,
    resp_signer_roster_seq: Option<u64>,
    resp_signer_device_id: Option<&str>,
    resp_signature_b64: Option<&str>,
    resp_pq_signature_b64: Option<&str>,
    expected_blob_id: &str,
    expected_key_version: u32,
    expected_revision: u64,
    expected_blob_sha256: &[u8; 32],
    expected_signed: Option<&SignedBlobFreshnessCommitment>,
) -> Result<ResourceCommitmentPinV2, CliError> {
    let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
    let rollback_code = storage_rollback_code(is_manifest);

    if resp_workspace_id != workspace_id.as_str() {
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "{op_label} workspace_id `{resp_workspace_id}` does not match expected `{}`",
                workspace_id.as_str()
            ),
        ));
    }
    if resp_resource_id != resource_id.as_str() {
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "{op_label} resource_id `{resp_resource_id}` does not match expected `{}`",
                resource_id.as_str()
            ),
        ));
    }
    if resp_blob_id != expected_blob_id {
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "{op_label} current_blob_id `{resp_blob_id}` does not match staged `{expected_blob_id}`"
            ),
        ));
    }
    if resp_key_version != expected_key_version {
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "{op_label} current_key_version {resp_key_version} does not match expected {expected_key_version}"
            ),
        ));
    }

    let expected_authority_seq = if let Some(signed) = expected_signed {
        if resp_revision != Some(signed.revision) || signed.revision != expected_revision {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "{op_label} current_revision {:?} does not match signed revision {}",
                    resp_revision, signed.revision
                ),
            ));
        }
        let Some(sha_hex) = resp_blob_sha256_hex else {
            return Err(CliError::security_code(
                rollback_code,
                format!("{op_label} missing current_blob_sha256_hex on signed commitment"),
            ));
        };
        let resp_sha = decode_hex_32(sha_hex, rollback_code, "current_blob_sha256_hex")?;
        if !constant_time_eq_digest(&resp_sha, expected_blob_sha256)
            || !constant_time_eq_digest(&resp_sha, &signed.blob_sha256)
        {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "{op_label} current_blob_sha256_hex does not match staged ciphertext digest"
                ),
            ));
        }
        let Some(prev_hex) = resp_prev_blob_sha256_hex else {
            return Err(CliError::security_code(
                rollback_code,
                format!("{op_label} missing prev_blob_sha256_hex on signed commitment"),
            ));
        };
        let resp_prev = decode_hex_32(prev_hex, rollback_code, "prev_blob_sha256_hex")?;
        if !constant_time_eq_digest(&resp_prev, &signed.prev_blob_sha256) {
            return Err(CliError::security_code(
                rollback_code,
                format!("{op_label} prev_blob_sha256_hex does not match signed commitment"),
            ));
        }
        if resp_sig_alg != Some(signed.signature_algorithm.as_str()) {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "{op_label} commitment_signature_algorithm {:?} does not match expected `{}`",
                    resp_sig_alg,
                    signed.signature_algorithm.as_str()
                ),
            ));
        }
        if resp_authority_seq != Some(signed.authority_seq) {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "{op_label} commitment_authority_seq {:?} does not match signed authority_seq {}",
                    resp_authority_seq, signed.authority_seq
                ),
            ));
        }
        if resp_signer_user_id != Some(signed.signer_user_id.as_str()) {
            return Err(CliError::security_code(
                rollback_code,
                format!("{op_label} commitment_signer_user_id does not match signed commitment"),
            ));
        }
        if resp_signer_root_generation != Some(signed.signer_root_generation) {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "{op_label} commitment_signer_root_generation {:?} does not match signed {}",
                    resp_signer_root_generation, signed.signer_root_generation
                ),
            ));
        }
        if resp_signer_roster_seq != Some(signed.signer_roster_seq) {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "{op_label} commitment_signer_roster_seq {:?} does not match signed {}",
                    resp_signer_roster_seq, signed.signer_roster_seq
                ),
            ));
        }
        if resp_signer_device_id != Some(signed.signer_device_id.as_str()) {
            return Err(CliError::security_code(
                rollback_code,
                format!("{op_label} commitment_signer_device_id does not match signed commitment"),
            ));
        }
        let Some(sig_b64) = resp_signature_b64 else {
            return Err(CliError::security_code(
                rollback_code,
                format!("{op_label} missing commitment_signature_b64 on signed commitment"),
            ));
        };
        let decoded_sig = BASE64_STANDARD.decode(sig_b64.trim()).map_err(|_| {
            CliError::security_code(
                rollback_code,
                format!("{op_label} commitment_signature_b64 is not valid Base64"),
            )
        })?;
        if decoded_sig.len() != ED25519_SIGNATURE_LEN
            || !constant_time_eq_bytes(decoded_sig.as_slice(), signed.signature.as_bytes())
        {
            return Err(CliError::security_code(
                rollback_code,
                format!("{op_label} commitment_signature_b64 does not match signed signature"),
            ));
        }
        match (resp_pq_signature_b64, signed.pq_signature.as_deref()) {
            (None, None) => {}
            (Some(resp_pq_b64), Some(expected_pq)) => {
                let decoded_pq = BASE64_STANDARD.decode(resp_pq_b64.trim()).map_err(|_| {
                    CliError::security_code(
                        rollback_code,
                        format!("{op_label} commitment_pq_signature_b64 is not valid Base64"),
                    )
                })?;
                if decoded_pq.len() != expected_pq.len()
                    || !constant_time_eq_bytes(decoded_pq.as_slice(), expected_pq)
                {
                    return Err(CliError::security_code(
                        rollback_code,
                        format!(
                            "{op_label} commitment_pq_signature_b64 does not match signed PQ signature"
                        ),
                    ));
                }
            }
            _ => {
                return Err(CliError::security_code(
                    rollback_code,
                    format!(
                        "{op_label} commitment_pq_signature_b64 presence does not match signed commitment"
                    ),
                ));
            }
        }
        Some(signed.authority_seq)
    } else {
        if resp_revision.is_some()
            || resp_blob_sha256_hex.is_some()
            || resp_prev_blob_sha256_hex.is_some()
            || resp_sig_alg.is_some()
            || resp_authority_seq.is_some()
            || resp_signer_user_id.is_some()
            || resp_signer_root_generation.is_some()
            || resp_signer_roster_seq.is_some()
            || resp_signer_device_id.is_some()
            || resp_signature_b64.is_some()
            || resp_pq_signature_b64.is_some()
        {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "{op_label} unexpectedly populated signed commitment fields on unsigned operation"
                ),
            ));
        }
        None
    };

    Ok(ResourceCommitmentPinV2 {
        highest_revision: expected_revision,
        last_blob_sha256_hex: hex::encode(expected_blob_sha256),
        last_commitment_authority_seq: expected_authority_seq,
        last_key_version: Some(expected_key_version),
    })
}

/// Layer A (sync, zero `.await`, zero disk I/O): validates that the server's
/// `POST /v1/workspaces/{ws}/resources/{res}/commitment` response matches ALL fields of the
/// client's staged/signed [`SignedBlobFreshnessCommitment`] BEFORE mutating local state,
/// persisting pins, or deleting superseded blobs.
#[allow(clippy::too_many_arguments)]
pub fn verify_commit_resource_blob_response(
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    committed: &CommitResourceBlobResponseDto,
    expected_blob_id: &str,
    expected_key_version: u32,
    expected_revision: u64,
    expected_blob_sha256: &[u8; 32],
    expected_signed: Option<&SignedBlobFreshnessCommitment>,
) -> Result<ResourceCommitmentPinV2, CliError> {
    verify_echoed_blob_commitment_fields(
        "commit response",
        workspace_id,
        resource_id,
        &committed.workspace_id,
        &committed.resource_id,
        &committed.current_blob_id,
        committed.current_key_version,
        committed.current_revision,
        committed.current_blob_sha256_hex.as_deref(),
        committed.prev_blob_sha256_hex.as_deref(),
        committed.commitment_signature_algorithm.as_deref(),
        committed.commitment_authority_seq,
        committed.commitment_signer_user_id.as_deref(),
        committed.commitment_signer_root_generation,
        committed.commitment_signer_roster_seq,
        committed.commitment_signer_device_id.as_deref(),
        committed.commitment_signature_b64.as_deref(),
        committed.commitment_pq_signature_b64.as_deref(),
        expected_blob_id,
        expected_key_version,
        expected_revision,
        expected_blob_sha256,
        expected_signed,
    )
}

/// Layer A (sync): validates that the server's `POST /v1/workspaces/{ws}/resources/{res}/envelopes`
/// create response matches the client's staged blob and signed [`SignedBlobFreshnessCommitment`]
/// BEFORE persisting local pins.
#[allow(clippy::too_many_arguments)]
pub fn verify_create_resource_envelopes_response(
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    created: &CreateResourceEnvelopesResponseDto,
    expected_blob_id: &str,
    expected_key_version: u32,
    expected_revision: u64,
    expected_blob_sha256: &[u8; 32],
    expected_signed: Option<&SignedBlobFreshnessCommitment>,
) -> Result<ResourceCommitmentPinV2, CliError> {
    verify_echoed_blob_commitment_fields(
        "create response",
        workspace_id,
        resource_id,
        &created.workspace_id,
        &created.resource_id,
        &created.current_blob_id,
        created.current_key_version,
        created.current_revision,
        created.current_blob_sha256_hex.as_deref(),
        created.prev_blob_sha256_hex.as_deref(),
        created.commitment_signature_algorithm.as_deref(),
        created.commitment_authority_seq,
        created.commitment_signer_user_id.as_deref(),
        created.commitment_signer_root_generation,
        created.commitment_signer_roster_seq,
        created.commitment_signer_device_id.as_deref(),
        created.commitment_signature_b64.as_deref(),
        created.commitment_pq_signature_b64.as_deref(),
        expected_blob_id,
        expected_key_version,
        expected_revision,
        expected_blob_sha256,
        expected_signed,
    )
}

/// Layer A (sync): validates that the server's `POST /v1/keys/rotate` response matches the
/// client's staged blob and signed [`SignedBlobFreshnessCommitment`] BEFORE persisting local pins
/// or deleting superseded blobs.
#[allow(clippy::too_many_arguments)]
pub fn verify_key_rotate_response(
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    rotated: &KeyRotateResponseDto,
    expected_blob_id: &str,
    expected_key_version: u32,
    expected_revision: u64,
    expected_blob_sha256: &[u8; 32],
    expected_signed: Option<&SignedBlobFreshnessCommitment>,
) -> Result<ResourceCommitmentPinV2, CliError> {
    verify_echoed_blob_commitment_fields(
        "key rotate response",
        workspace_id,
        resource_id,
        &rotated.workspace_id,
        &rotated.resource_id,
        &rotated.current_blob_id,
        rotated.current_key_version,
        rotated.current_revision,
        rotated.current_blob_sha256_hex.as_deref(),
        rotated.prev_blob_sha256_hex.as_deref(),
        rotated.commitment_signature_algorithm.as_deref(),
        rotated.commitment_authority_seq,
        rotated.commitment_signer_user_id.as_deref(),
        rotated.commitment_signer_root_generation,
        rotated.commitment_signer_roster_seq,
        rotated.commitment_signer_device_id.as_deref(),
        rotated.commitment_signature_b64.as_deref(),
        rotated.commitment_pq_signature_b64.as_deref(),
        expected_blob_id,
        expected_key_version,
        expected_revision,
        expected_blob_sha256,
        expected_signed,
    )
}

/// Layer A (sync, zero `.await`, zero disk I/O): signs an [`UnsignedBlobFreshnessCommitment`]
/// using the unlocked v3 device keypair (`DSK_d` inside swap-pinned `SecretBuffer` with
/// `scrub_stack_frame()`).
#[allow(clippy::too_many_arguments)]
pub fn build_signed_blob_commitment(
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    key_version: u32,
    revision: u64,
    blob_id: &str,
    blob_sha256: [u8; 32],
    prev_blob_sha256: [u8; 32],
    signer_user_id: &str,
    signer_device_id: &DeviceId,
    coords: CallerCommitmentSignerCoords,
) -> Result<SignedBlobFreshnessCommitment, CliError> {
    let unsigned = UnsignedBlobFreshnessCommitment {
        workspace_id: workspace_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        key_version,
        revision,
        blob_id: blob_id.to_owned(),
        blob_sha256,
        prev_blob_sha256,
        authority_seq: coords.authority_seq,
        signer_user_id: signer_user_id.to_owned(),
        signer_root_generation: coords.signer_root_generation,
        signer_roster_seq: coords.signer_roster_seq,
        signer_device_id: signer_device_id.as_str().to_owned(),
    };
    keypair_handle.with_lock(|kp| kp.sign_blob_freshness_commitment(unsigned))
}

/// Layer A (sync disk I/O — call directly in CLI, or inside `tokio::task::spawn_blocking` in Desktop):
/// atomically and monotonically persists a verified [`ResourceCommitmentPinV2`] to `WorkspaceStateStore` v2.
pub fn persist_resource_commitment_pin(
    ws_store: &WorkspaceStateStore,
    workspace_id: &WorkspaceId,
    resource_id: &str,
    pin: &ResourceCommitmentPinV2,
    manifest_blob_id: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(), CliError> {
    ws_store.update_security_pin(workspace_id, manifest_blob_id, now, |sec| {
        if let Some(existing) = sec.resource_commitment_pins.get(resource_id) {
            let merged = merge_single_resource_commitment_pin(resource_id, existing, pin, true)?;
            sec.resource_commitment_pins
                .insert(resource_id.to_owned(), merged);
        } else {
            sec.record_resource_commitment_pin(resource_id, pin.clone())?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Layer B (async): prefetches the verified `WorkspaceAuthorityStatement` chain (reusing
/// `existing_authority` if supplied) and the commitment signer's historical device roster via
/// `GET /v1/workspaces/{ws}/historical-signers/{uid}/roster`.
pub async fn prefetch_commitment_verification_inputs(
    api: &VeilApiClient,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    retrieved: &KeyEnvelopeAccessResponseDto,
    local_ws: Option<&LocalWorkspaceStateV2>,
    existing_authority: Option<&VerifiedWorkspaceAuthorityChain>,
) -> Result<PrefetchedBlobVerificationInputs, CliError> {
    let Some(comm) = extract_and_cross_check_blob_commitment(retrieved)? else {
        return Ok(PrefetchedBlobVerificationInputs::default());
    };

    let authority_chain = if let Some(existing) = existing_authority {
        // If the commitment references an authority_seq newer than our cached chain, refresh.
        if (existing.statements.len() as u64) >= comm.authority_seq {
            existing.clone()
        } else {
            fetch_and_verify_workspace_authority(api, session, workspace_id, local_ws).await?
        }
    } else {
        fetch_and_verify_workspace_authority(api, session, workspace_id, local_ws).await?
    };

    let signer_uid = UserId::new(&comm.signer_user_id).map_err(|err| {
        CliError::security_code(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "invalid commitment signer_user_id `{}`: {err}",
                comm.signer_user_id
            ),
        )
    })?;
    let hist_resp = api
        .get_historical_signer_roster(&session.access_token, workspace_id, &signer_uid, None, None)
        .await
        .map_err(|err| {
            CliError::security_code(
                ERR_BLOB_ROLLBACK_DETECTED,
                format!(
                    "failed to fetch historical signer roster for `{}`: {err}",
                    comm.signer_user_id
                ),
            )
        })?;
    let mut signer_roster_statements = Vec::with_capacity(hist_resp.statements.len());
    for dto in &hist_resp.statements {
        signer_roster_statements.push(dto.to_statement()?);
    }

    Ok(PrefetchedBlobVerificationInputs {
        authority_chain: Some(authority_chain),
        signer_roster_statements: Some(signer_roster_statements),
    })
}

/// Layer B (async CLI convenience): verifies a fetched ciphertext blob against the server-signed
/// capability claim, `BlobFreshnessCommitment`, `WorkspaceAuthorityStatement`, historical signer
/// roster, and local monotonic pin in `WorkspaceStateStore` v2 **STRICTLY BEFORE** decryption.
///
/// For non-manifest documents, atomically persists the verified pin in `WorkspaceStateStore` v2.
/// For workspace manifests, callers MUST subsequently invoke [`verify_opened_manifest_commitment`]
/// immediately after `EncryptedWorkspaceManifest::open` (which persists the verified manifest pin).
///
/// # Security Contract for `verified_wkek_commitment`
/// Callers MUST ONLY pass `Some(&comm)` from a `verification_gate.rs`-verified
/// [`WkekEpochCommitment`] (`VerifiedUnlockedWorkspaceEpoch::head_commitment`), never decoded
/// directly from untrusted `retrieved.wkek_commitment`. Pass `None` if no verified commitment is
/// held (fails closed).
#[allow(clippy::too_many_arguments)]
pub async fn verify_fetched_blob_commitment(
    api: &VeilApiClient,
    store: &SessionStore,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    fetched_bytes: &[u8],
    expected_blob_id: &str,
    actual_blob_id: &str,
    retrieved: &KeyEnvelopeAccessResponseDto,
    existing_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    verified_wkek_commitment: Option<&WkekEpochCommitment>,
    require_owner_or_admin_for_manifest_kv_bump: bool,
    require_blob_commitments: bool,
    now: DateTime<Utc>,
) -> Result<VerifiedBlobCommitmentOutcome, CliError> {
    let ws_store = WorkspaceStateStore::from_session_store(store);
    let local_ws = ws_store.load_optional_v2(workspace_id)?;
    let local_pin = local_ws
        .as_ref()
        .and_then(|w| w.security_pin.resource_commitment_pin(resource_id.as_str()));
    let local_highest_wk_version = local_ws
        .as_ref()
        .and_then(|w| w.security_pin.highest_wk_version);

    let prefetched = prefetch_commitment_verification_inputs(
        api,
        session,
        workspace_id,
        retrieved,
        local_ws.as_ref(),
        existing_authority,
    )
    .await?;

    let outcome = verify_fetched_blob_commitment_sync(
        workspace_id,
        resource_id,
        fetched_bytes,
        expected_blob_id,
        actual_blob_id,
        retrieved,
        local_pin,
        local_highest_wk_version,
        prefetched.authority_chain.as_ref(),
        prefetched.signer_roster_statements.as_deref(),
        verified_wkek_commitment,
        require_owner_or_admin_for_manifest_kv_bump,
        require_blob_commitments,
    )?;

    let non_empty_authority = prefetched
        .authority_chain
        .as_ref()
        .filter(|chain| !chain.statements.is_empty());
    let non_manifest_pin = if is_workspace_manifest_resource_id(resource_id.as_str()) {
        None
    } else {
        outcome.verified_commitment_pin.as_ref()
    };

    // [M-5] Atomically persist verified WorkspaceAuthorityStatement pins alongside
    // resource_commitment_pins whenever `prefetched.authority_chain` is non-empty.
    if non_empty_authority.is_some() || non_manifest_pin.is_some() {
        ws_store.update_security_pin(workspace_id, None, now, |sec| {
            if let Some(chain) = non_empty_authority {
                update_authority_pin_fields(sec, chain);
            }
            if let Some(pin) = non_manifest_pin {
                if let Some(existing) = sec.resource_commitment_pins.get(resource_id.as_str()) {
                    let merged = merge_single_resource_commitment_pin(
                        resource_id.as_str(),
                        existing,
                        pin,
                        true,
                    )?;
                    sec.resource_commitment_pins
                        .insert(resource_id.as_str().to_owned(), merged);
                } else {
                    sec.record_resource_commitment_pin(resource_id.as_str(), pin.clone())?;
                }
            }
            Ok(())
        })?;
    }

    Ok(outcome)
}

/// Layer B (CLI convenience): verifies an opened `WorkspaceManifest`'s revision and ciphertext
/// SHA-256 against the server-committed revision (when committed) and local monotonic pin (ALWAYS),
/// then atomically persists the updated manifest pin in `WorkspaceStateStore` v2.
#[allow(clippy::too_many_arguments)]
pub fn verify_opened_manifest_commitment(
    store: &SessionStore,
    workspace_id: &WorkspaceId,
    manifest_revision: u64,
    expected_server_revision: Option<u64>,
    ciphertext_sha256_hex: &str,
    commitment_authority_seq: Option<u64>,
    current_key_version: Option<u32>,
    manifest_blob_id: Option<&str>,
    now: DateTime<Utc>,
) -> Result<ResourceCommitmentPinV2, CliError> {
    let ws_store = WorkspaceStateStore::from_session_store(store);
    let local_ws = ws_store.load_optional_v2(workspace_id)?;
    let local_pin = local_ws
        .as_ref()
        .and_then(|w| w.security_pin.manifest_commitment_pin());

    let verified_pin = verify_opened_manifest_commitment_sync(
        workspace_id,
        manifest_revision,
        expected_server_revision,
        ciphertext_sha256_hex,
        commitment_authority_seq,
        current_key_version,
        local_pin,
    )?;

    persist_resource_commitment_pin(
        &ws_store,
        workspace_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        &verified_pin,
        manifest_blob_id,
        now,
    )?;

    Ok(verified_pin)
}

/// Resolves the authenticated caller's verified `(authority_seq, signer_root_generation,
/// signer_roster_seq)` coordinates for signing a `BlobFreshnessCommitment` on create, rotate,
/// or CAS commit.
///
/// Returns `Ok(None)` ONLY on pre-Story-3 legacy unsigned workspaces (zero authority statements).
/// Fails closed with `ERR_WORKSPACE_AUTHORITY_INVALID` / `ERR_DEVICE_ROSTER_UNVERIFIED` whenever
/// the workspace IS signed (`latest_auth.is_some()`) and the caller is absent from the authority
/// statement or lacks a verified signed device roster.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_caller_commitment_signer_coords(
    api: &VeilApiClient,
    store: &SessionStore,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    device_id: &DeviceId,
    verified_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    now: DateTime<Utc>,
) -> Result<Option<CallerCommitmentSignerCoords>, CliError> {
    let ws_store = WorkspaceStateStore::from_session_store(store);
    let local_ws = ws_store.load_optional_v2(workspace_id)?;

    let authority_chain = match verified_authority {
        Some(existing) if !existing.statements.is_empty() => existing.clone(),
        _ => {
            fetch_and_verify_workspace_authority(api, session, workspace_id, local_ws.as_ref())
                .await?
        }
    };
    let Some(latest_auth) = authority_chain.latest() else {
        // Legacy unsigned workspace (0 WorkspaceAuthorityStatement rows).
        return Ok(None);
    };

    // [M-5] Persist verified authority pin monotonically.
    ws_store.update_security_pin(workspace_id, None, now, |sec| {
        update_authority_pin_fields(sec, &authority_chain);
        Ok(())
    })?;

    let caller_uid = UserId::new(&session.user_id)?;
    let Some(caller_auth_rpk) = authority_chain.member_root_pk(caller_uid.as_str())? else {
        // [M-6] Signed workspace: caller MUST be present in the verified authority statement.
        return Err(CliError::security_code(
            ERR_WORKSPACE_AUTHORITY_INVALID,
            format!(
                "authenticated user `{}` is absent from verified workspace authority statement seq {} in workspace `{}`",
                caller_uid.as_str(),
                latest_auth.authority_seq,
                workspace_id.as_str()
            ),
        ));
    };

    let own_devices = api.list_all_devices(&session.access_token).await?;
    let own_views: Vec<DirectoryDeviceView<'_>> = own_devices
        .devices
        .iter()
        .map(DirectoryDeviceView::from)
        .collect();
    let pin_store = IdentityPinStore::from_session_store(store);
    let mut identity_pins = pin_store.load_snapshot()?;
    let (_, caller_roster_head) = verify_recipient_devices_against_roster(
        api.base_url(),
        &caller_uid,
        &own_views,
        own_devices.root_identity.as_ref(),
        own_devices.roster_statement.as_ref(),
        &own_devices.roster_statements,
        Some(&caller_auth_rpk),
        &mut identity_pins,
        Some((store, device_id)),
        false,
        now,
    )?;
    pin_store.save_snapshot(&identity_pins)?;
    let Some(roster_head) = caller_roster_head else {
        // [M-6] Signed workspace: never silently downgrade to unsigned when roster head is absent.
        return Err(CliError::security_code(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!(
                "caller `{}` lacks a verified signed device roster on signed workspace `{}`",
                caller_uid.as_str(),
                workspace_id.as_str()
            ),
        ));
    };

    Ok(Some(CallerCommitmentSignerCoords {
        authority_seq: latest_auth.authority_seq,
        signer_root_generation: roster_head.root_generation,
        signer_roster_seq: roster_head.roster_seq,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use veil_crypto::{
        CipherSuite, DEVICE_ROSTER_FORMAT_VERSION, DeviceRosterEntry, Ed25519SigningKey,
        HybridClientKeyPair, MemoryLockPolicy, RosterKemAlgorithm, UnsignedDeviceRosterStatement,
        UnsignedWkekEpochCommitment, UnsignedWorkspaceAuthorityStatement,
        WORKSPACE_AUTHORITY_FORMAT_VERSION, WkekRecipientDevice, WkekWrapPosture,
        WorkspaceAuthorityMember, compute_recipient_devices_hash, compute_wkek_key_commitment,
        generate_symmetric_key, hash_workspace_authority_statement, sign_blob_freshness_commitment,
        sign_device_roster_statement, sign_wkek_epoch_commitment,
        sign_workspace_authority_statement,
    };

    use crate::capability::{
        CAPABILITY_SIGNATURE_ALGORITHM, CapabilityAccessMode, CapabilityClaimsDto,
        SignedCapabilityClaimDto,
    };
    use crate::client::KeyEnvelopeAccessResponseDto;

    fn make_roster_entry(
        dev_id: &str,
        status: RosterDeviceStatus,
        kem: &HybridClientKeyPair,
        dsk: &Ed25519SigningKey,
        enrolled_at: i64,
        revoked_at: Option<i64>,
    ) -> DeviceRosterEntry {
        DeviceRosterEntry {
            device_id: dev_id.to_owned(),
            status,
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *kem.public_key().x25519.as_bytes(),
            public_key_mlkem: kem.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: *dsk.verifying_key().unwrap().as_bytes(),
            enrolled_at,
            revoked_at,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_retrieved(
        ws_id: &WorkspaceId,
        res_id: &ResourceId,
        key_version: u32,
        revision: u64,
        blob_id: &str,
        blob_bytes: &[u8],
        prev_sha: [u8; 32],
        authority_seq: u64,
        signer_user_id: &str,
        signer_root_generation: u64,
        signer_roster_seq: u64,
        signer_device_id: &str,
        signer_dsk: &Ed25519SigningKey,
    ) -> KeyEnvelopeAccessResponseDto {
        let now = Utc::now();
        let sha = sha256_bytes(blob_bytes);
        let sha_hex = hex::encode(sha);
        let unsigned = UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.as_str().to_owned(),
            resource_id: res_id.as_str().to_owned(),
            key_version,
            revision,
            blob_id: blob_id.to_owned(),
            blob_sha256: sha,
            prev_blob_sha256: prev_sha,
            authority_seq,
            signer_user_id: signer_user_id.to_owned(),
            signer_root_generation,
            signer_roster_seq,
            signer_device_id: signer_device_id.to_owned(),
        };
        let signed = veil_crypto::sign_blob_freshness_commitment(unsigned, signer_dsk).unwrap();
        KeyEnvelopeAccessResponseDto {
            workspace_id: ws_id.as_str().to_owned(),
            resource_id: res_id.as_str().to_owned(),
            current_blob_id: blob_id.to_owned(),
            current_key_version: key_version,
            user_id: signer_user_id.to_owned(),
            device_id: signer_device_id.to_owned(),
            totp_verified: true,
            totp_verified_at: now,
            envelopes: Vec::new(),
            workspace_wrapped_dek: None,
            current_wk_version: Some(key_version),
            wkek_epoch_status: Some("active".to_owned()),
            wkek_stale_reason: None,
            wkek_stale_since: None,
            capability_claim: SignedCapabilityClaimDto {
                signature_algorithm: CAPABILITY_SIGNATURE_ALGORITHM.to_owned(),
                signature_b64: BASE64_STANDARD.encode([0u8; 64]),
                claims: CapabilityClaimsDto {
                    claim_id: uuid::Uuid::new_v4(),
                    server_key_id: "srv-test".to_owned(),
                    user_id: signer_user_id.to_owned(),
                    device_id: signer_device_id.to_owned(),
                    workspace_id: ws_id.as_str().to_owned(),
                    resource_id: res_id.as_str().to_owned(),
                    key_version,
                    access_mode: CapabilityAccessMode::Editable,
                    watermark_required: false,
                    watermark_label: None,
                    retrieval_nonce: Some("nonce".to_owned()),
                    current_blob_id: Some(blob_id.to_owned()),
                    current_blob_sha256_hex: Some(sha_hex.clone()),
                    current_revision: Some(revision),
                    issued_at: now,
                    expires_at: now + TimeDelta::minutes(5),
                },
            },
            active_recipient_user_ids: Vec::new(),
            all_active_envelopes_pq_hybrid: Some(true),
            wkek_commitment: None,
            current_blob_sha256_hex: Some(sha_hex),
            prev_blob_sha256_hex: Some(hex::encode(prev_sha)),
            current_revision: Some(revision),
            commitment_signature_algorithm: Some("ed25519".to_owned()),
            commitment_authority_seq: Some(authority_seq),
            commitment_signer_user_id: Some(signer_user_id.to_owned()),
            commitment_signer_root_generation: Some(signer_root_generation),
            commitment_signer_roster_seq: Some(signer_roster_seq),
            commitment_signer_device_id: Some(signer_device_id.to_owned()),
            commitment_signature_b64: Some(BASE64_STANDARD.encode(signed.signature.as_bytes())),
            commitment_pq_signature_b64: None,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn verify_fetched_blob_commitment_enforces_all_adr005_invariants() {
        let ws_id = WorkspaceId::new("ws_44444444-4444-4555-8666-777777777777").unwrap();
        let doc_id = ResourceId::new("res_doc_unit_1").unwrap();
        let man_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

        let owner_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let editor_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let viewer_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let editor_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let viewer_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();

        let auth1 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_id.as_str().to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_000,
                members: vec![
                    WorkspaceAuthorityMember {
                        user_id: "usr_editor".to_owned(),
                        role: WorkspaceAuthorityRole::Editor,
                        member_root_pk: editor_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: "usr_owner".to_owned(),
                        role: WorkspaceAuthorityRole::Owner,
                        member_root_pk: owner_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: "usr_viewer".to_owned(),
                        role: WorkspaceAuthorityRole::Viewer,
                        member_root_pk: viewer_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                ],
                signer_user_id: "usr_owner".to_owned(),
            },
            &owner_rsk,
        )
        .unwrap();
        let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();
        let chain = VerifiedWorkspaceAuthorityChain {
            statements: vec![auth1],
            hashes: vec![auth1_hash],
            genesis_wk_version: Some(1),
        };
        let _ = (
            DEVICE_ROSTER_FORMAT_VERSION,
            WORKSPACE_AUTHORITY_FORMAT_VERSION,
        );

        // Editor roster: seq 1 Active, seq 2 Revoked (tombstoned later!).
        let ed_kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let vw_kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let ed_r1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_editor".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_000,
                entries: vec![make_roster_entry(
                    "dev_ed_1",
                    RosterDeviceStatus::Active,
                    &ed_kem,
                    &editor_dsk,
                    1_770_000_000,
                    None,
                )],
            },
            &editor_rsk,
        )
        .unwrap();
        let ed_r1_hash = veil_crypto::hash_device_roster_statement(&ed_r1).unwrap();
        let ed_r2 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_editor".to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: ed_r1_hash,
                issued_at: 1_770_000_100,
                entries: vec![make_roster_entry(
                    "dev_ed_1",
                    RosterDeviceStatus::Revoked,
                    &ed_kem,
                    &editor_dsk,
                    1_770_000_000,
                    Some(1_770_000_100),
                )],
            },
            &editor_rsk,
        )
        .unwrap();
        let editor_roster = vec![ed_r1, ed_r2];

        let vw_r1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: "usr_viewer".to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_000,
                entries: vec![make_roster_entry(
                    "dev_vw_1",
                    RosterDeviceStatus::Active,
                    &vw_kem,
                    &viewer_dsk,
                    1_770_000_000,
                    None,
                )],
            },
            &viewer_rsk,
        )
        .unwrap();

        // 1. Valid committed doc rev 1 signed by editor at roster_seq 1 (even though revoked at seq 2!).
        let bytes1 = b"ciphertext-rev-1";
        let ret1 = make_signed_retrieved(
            &ws_id,
            &doc_id,
            1,
            1,
            "blob_1",
            bytes1,
            [0u8; 32],
            1,
            "usr_editor",
            1,
            1,
            "dev_ed_1",
            &editor_dsk,
        );
        let out1 = verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            bytes1,
            "blob_1",
            "blob_1",
            &ret1,
            None,
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap();
        let pin1 = out1.verified_commitment_pin.unwrap();
        assert_eq!(pin1.highest_revision, 1);

        // 2. Ciphertext tampering -> BLOB_ROLLBACK_DETECTED.
        let err = verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            b"tampered-bytes",
            "blob_1",
            "blob_1",
            &ret1,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 3. Single-step fork (rev 2 with wrong prev_sha) -> BLOB_ROLLBACK_DETECTED.
        let bytes2 = b"ciphertext-rev-2-fork";
        let ret2_fork = make_signed_retrieved(
            &ws_id,
            &doc_id,
            1,
            2,
            "blob_2",
            bytes2,
            [0xEEu8; 32],
            1,
            "usr_editor",
            1,
            1,
            "dev_ed_1",
            &editor_dsk,
        );
        let err = verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            bytes2,
            "blob_2",
            "blob_2",
            &ret2_fork,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 4. Revoked-before-signing (claiming roster_seq 2 where dev_ed_1 is Revoked) -> BLOB_ROLLBACK_DETECTED.
        let ret_revoked = make_signed_retrieved(
            &ws_id,
            &doc_id,
            1,
            2,
            "blob_2r",
            bytes2,
            sha256_bytes(bytes1),
            1,
            "usr_editor",
            1,
            2,
            "dev_ed_1",
            &editor_dsk,
        );
        let err = verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            bytes2,
            "blob_2r",
            "blob_2r",
            &ret_revoked,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 5. Viewer collusion forgery -> BLOB_ROLLBACK_DETECTED.
        let ret_viewer = make_signed_retrieved(
            &ws_id,
            &doc_id,
            1,
            2,
            "blob_2v",
            bytes2,
            sha256_bytes(bytes1),
            1,
            "usr_viewer",
            1,
            1,
            "dev_vw_1",
            &viewer_dsk,
        );
        let err = verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            bytes2,
            "blob_2v",
            "blob_2v",
            &ret_viewer,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&[vw_r1]),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 6. Editor manifest key-version bump (v1 -> v2) -> BLOB_ROLLBACK_DETECTED.
        let man_bytes_v2 = b"manifest-kv2";
        let ret_ed_kv2 = make_signed_retrieved(
            &ws_id,
            &man_id,
            2,
            2,
            "blob_m2",
            man_bytes_v2,
            sha256_bytes(bytes1),
            1,
            "usr_editor",
            1,
            1,
            "dev_ed_1",
            &editor_dsk,
        );
        let err = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_bytes_v2,
            "blob_m2",
            "blob_m2",
            &ret_ed_kv2,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 7. Pre-ADR-005 uncommitted legacy rev 7 manifest -> backfill rev 8 with prev = [0u8; 32] succeeds!
        let legacy_pin = ResourceCommitmentPinV2 {
            highest_revision: 7,
            last_blob_sha256_hex: hex::encode(sha256_bytes(b"legacy-rev-7")),
            last_commitment_authority_seq: None,
            last_key_version: Some(1),
        };
        let backfill_bytes = b"backfill-rev-8";
        let ret_backfill = make_signed_retrieved(
            &ws_id,
            &man_id,
            1,
            8,
            "blob_m8",
            backfill_bytes,
            [0u8; 32],
            1,
            "usr_editor",
            1,
            1,
            "dev_ed_1",
            &editor_dsk,
        );
        let out_backfill = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            backfill_bytes,
            "blob_m8",
            "blob_m8",
            &ret_backfill,
            Some(&legacy_pin),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap();
        assert_eq!(out_backfill.expected_server_revision, Some(8));

        // 8. verify_opened_manifest_commitment_sync catches revision mismatch, local regression, and key_version regression.
        let err = verify_opened_manifest_commitment_sync(
            &ws_id,
            7,
            Some(8),
            &out_backfill.blob_sha256_hex,
            Some(1),
            Some(1),
            Some(&legacy_pin),
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        let kv2_pin = ResourceCommitmentPinV2 {
            highest_revision: 2,
            last_blob_sha256_hex: hex::encode(sha256_bytes(b"manifest-rev2-kv2")),
            last_commitment_authority_seq: Some(1),
            last_key_version: Some(2),
        };
        let err_kv_reg = verify_opened_manifest_commitment_sync(
            &ws_id,
            3,
            Some(3),
            &hex::encode(sha256_bytes(b"manifest-rev3-kv1")),
            Some(1),
            Some(1),
            Some(&kv2_pin),
        )
        .unwrap_err();
        assert!(err_kv_reg.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        // 9. Finding 1: committed pin (rev=1, auth_seq=Some(1)) followed by rev=3 (>= +2) with prev=[0u8; 32]
        //    MUST fail closed with ERR_BLOB_ROLLBACK_DETECTED (doc) / ERR_MANIFEST_ROLLBACK_DETECTED (manifest).
        let bytes3 = b"ciphertext-rev-3-zero-prev";
        let ret3_zero_prev = make_signed_retrieved(
            &ws_id,
            &doc_id,
            1,
            3,
            "blob_3_zero",
            bytes3,
            [0u8; 32],
            1,
            "usr_editor",
            1,
            1,
            "dev_ed_1",
            &editor_dsk,
        );
        let err_zero_multistep = verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            bytes3,
            "blob_3_zero",
            "blob_3_zero",
            &ret3_zero_prev,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err_zero_multistep.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 10. Genuine Ed25519 WkekEpochCommitment verification & fail-closed checks:
        //     Build real Owner-signed WkekEpochCommitment[1] and WkekEpochCommitment[2] using
        //     real HKDF key commitments and Ed25519 signatures (ZERO dummy signatures in positive fixtures).
        let owner_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let owner_kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let wkek1 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
        let wkek2 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
        let rec_hash = compute_recipient_devices_hash(&[WkekRecipientDevice {
            user_id: "usr_owner".to_owned(),
            device_id: "dev_owner_1".to_owned(),
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *owner_kem.public_key().x25519.as_bytes(),
            public_key_mlkem768: owner_kem.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: owner_dsk.verifying_key().unwrap(),
        }])
        .unwrap();
        let kc1 = compute_wkek_key_commitment(
            &wkek1,
            ws_id.as_str(),
            1,
            &[0u8; 32],
            1,
            &auth1_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let wkek_comm1 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 1,
                prev_commitment_hash: [0u8; 32],
                authority_seq: 1,
                authority_statement_hash: auth1_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc1,
                issued_at: 1_770_000_010,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_owner_1".to_owned()),
            },
            &owner_dsk,
        )
        .unwrap();
        let wkek_comm1_hash = wkek_comm1.commitment_hash().unwrap();
        let kc2 = compute_wkek_key_commitment(
            &wkek2,
            ws_id.as_str(),
            2,
            &wkek_comm1_hash,
            1,
            &auth1_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let wkek_comm2 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 2,
                prev_commitment_hash: wkek_comm1_hash,
                authority_seq: 1,
                authority_statement_hash: auth1_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc2,
                issued_at: 1_770_000_050,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_owner_1".to_owned()),
            },
            &owner_dsk,
        )
        .unwrap();
        verify_wkek_epoch_commitment(&wkek_comm2, &owner_dsk.verifying_key().unwrap()).unwrap();

        let wkek_comm2_root = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 2,
                prev_commitment_hash: wkek_comm1_hash,
                authority_seq: 1,
                authority_statement_hash: auth1_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc2,
                issued_at: 1_770_000_050,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 0,
                signer_device_id: None,
            },
            &owner_rsk,
        )
        .unwrap();
        verify_wkek_epoch_commitment(&wkek_comm2_root, &owner_rsk.verifying_key().unwrap())
            .unwrap();

        let man_rev3_bytes = b"manifest-rev3-kv2-by-editor";
        let ret_ed_rev3_kv2 = make_signed_retrieved(
            &ws_id,
            &man_id,
            2,
            3,
            "blob_m3",
            man_rev3_bytes,
            sha256_bytes(b"manifest-rev2-kv2-by-owner"),
            1,
            "usr_editor",
            1,
            1,
            "dev_ed_1",
            &editor_dsk,
        );

        // (a) Positive offline workflow: retrieved.wkek_commitment == None (simulating GET /wkek-commitment
        //     fallback) + genuine verified_wkek_commitment == Some(&wkek_comm2) -> SUCCEEDS!
        assert!(ret_ed_rev3_kv2.wkek_commitment.is_none());
        let out_offline_ok = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_ed_rev3_kv2,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            Some(&wkek_comm2),
            false,
            false,
        )
        .unwrap();
        assert_eq!(out_offline_ok.expected_server_revision, Some(3));

        // Also positive for root-signed WkekEpochCommitment[2]:
        let out_root_ok = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_ed_rev3_kv2,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            Some(&wkek_comm2_root),
            false,
            false,
        )
        .unwrap();
        assert_eq!(out_root_ok.expected_server_revision, Some(3));

        // (b) Negative: multi-step rev=1->3 kv=1->2 with verified_wkek_commitment == None -> FAILS CLOSED!
        let err_no_wkek = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_ed_rev3_kv2,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err_no_wkek.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // Negative forged unverified DTO: even when server attaches a forged inline retrieved.wkek_commitment
        // (with bogus [0x55; 64] signature), verified_wkek_commitment == None MUST FAIL CLOSED (pinned & unpinned)!
        let mut ret_with_forged_dto = ret_ed_rev3_kv2.clone();
        ret_with_forged_dto.wkek_commitment = Some(crate::client::WkekEpochCommitmentDto {
            format_version: 1,
            signature_algorithm: "ed25519".to_owned(),
            workspace_id: ws_id.as_str().to_owned(),
            wk_version: 2,
            prev_commitment_hash_hex: hex::encode(wkek_comm1_hash),
            commitment_hash_hex: hex::encode(wkek_comm2.commitment_hash().unwrap()),
            authority_seq: 1,
            authority_statement_hash_hex: hex::encode(auth1_hash),
            wrap_posture: "strict_pq_hybrid".to_owned(),
            payload_cipher_suite: "aes-256-gcm".to_owned(),
            recipient_devices_hash_hex: hex::encode(rec_hash),
            wkek_key_commitment_hex: hex::encode(kc2),
            issued_at: 1_770_000_050,
            recorded_at: Utc::now(),
            signer_user_id: "usr_owner".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_owner_1".to_owned()),
            signature_b64: BASE64_STANDARD.encode([0x55u8; 64]),
            pq_signature_b64: None,
        });
        let err_forged_dto_pinned = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_with_forged_dto,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err_forged_dto_pinned.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        let err_forged_dto_unpinned = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_with_forged_dto,
            None,
            None,
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err_forged_dto_unpinned.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // (c) Negative single-step Editor KV bump (pin rev=2, kv=1 -> rev=3, kv=2) STILL FAILS CLOSED
        //     even WITH genuine verified_wkek_commitment == Some(&wkek_comm2)!
        let pin_rev2_kv1 = ResourceCommitmentPinV2 {
            highest_revision: 2,
            last_blob_sha256_hex: hex::encode(sha256_bytes(b"manifest-rev2-kv2-by-owner")),
            last_commitment_authority_seq: Some(1),
            last_key_version: Some(1),
        };
        let err_single_step_ed_kv = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_ed_rev3_kv2,
            Some(&pin_rev2_kv1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            Some(&wkek_comm2),
            false,
            false,
        )
        .unwrap_err();
        assert!(err_single_step_ed_kv.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // (d) Negative defense-in-depth checks on verified_wkek_commitment:
        // d1. Wrong wk_version (wk_version=1 != 2) -> FAILS CLOSED!
        let err_wrong_ver = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_ed_rev3_kv2,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            Some(&wkek_comm1),
            false,
            false,
        )
        .unwrap_err();
        assert!(err_wrong_ver.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // d2. Editor-signed WkekEpochCommitment -> FAILS CLOSED!
        let wkek_comm2_by_editor = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 2,
                prev_commitment_hash: wkek_comm1_hash,
                authority_seq: 1,
                authority_statement_hash: auth1_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc2,
                issued_at: 1_770_000_050,
                signer_user_id: "usr_editor".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_ed_1".to_owned()),
            },
            &editor_dsk,
        )
        .unwrap();
        let err_editor_wkek = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_ed_rev3_kv2,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            Some(&wkek_comm2_by_editor),
            false,
            false,
        )
        .unwrap_err();
        assert!(err_editor_wkek.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // d3. Wrong authority_statement_hash -> FAILS CLOSED!
        let mut wkek_comm2_bad_auth_hash = wkek_comm2.clone();
        wkek_comm2_bad_auth_hash.authority_statement_hash[0] ^= 0xFF;
        let err_bad_auth_hash = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_ed_rev3_kv2,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            Some(&wkek_comm2_bad_auth_hash),
            false,
            false,
        )
        .unwrap_err();
        assert!(err_bad_auth_hash.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // d4. Tampered root-signed signature (1-bit flip) -> FAILS CLOSED!
        let mut wkek_comm2_root_tampered = wkek_comm2_root.clone();
        let mut sig_bytes = *wkek_comm2_root_tampered.signature.as_bytes();
        sig_bytes[0] ^= 0x01;
        wkek_comm2_root_tampered.signature = Ed25519Signature::from_bytes(sig_bytes);
        let err_tampered_root_sig = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_rev3_bytes,
            "blob_m3",
            "blob_m3",
            &ret_ed_rev3_kv2,
            Some(&pin1),
            Some(1),
            Some(&chain),
            Some(&editor_roster),
            Some(&wkek_comm2_root_tampered),
            false,
            false,
        )
        .unwrap_err();
        assert!(err_tampered_root_sig.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // (e) Defense-in-depth: local_pin == None + local_highest_wk_version == Some(2) +
        //     retrieved.current_key_version == 1 on manifest -> FAILS CLOSED with ERR_MANIFEST_ROLLBACK_DETECTED!
        let man_bytes_v1_downgrade = b"manifest-downgraded-kv1";
        let ret_man_kv1 = make_signed_retrieved(
            &ws_id,
            &man_id,
            1,
            2,
            "blob_m1_down",
            man_bytes_v1_downgrade,
            sha256_bytes(bytes1),
            1,
            "usr_editor",
            1,
            1,
            "dev_ed_1",
            &editor_dsk,
        );
        let err_unpinned_wk_downgrade = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_bytes_v1_downgrade,
            "blob_m1_down",
            "blob_m1_down",
            &ret_man_kv1,
            None,
            Some(2),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err_unpinned_wk_downgrade.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        // Also check legacy uncommitted manifest read with local_pin == None & local_highest_wk_version == Some(2):
        let mut ret_man_uncommitted_kv1 = ret_man_kv1.clone();
        ret_man_uncommitted_kv1.current_blob_sha256_hex = None;
        ret_man_uncommitted_kv1.prev_blob_sha256_hex = None;
        ret_man_uncommitted_kv1.current_revision = None;
        ret_man_uncommitted_kv1.commitment_signature_algorithm = None;
        ret_man_uncommitted_kv1.commitment_authority_seq = None;
        ret_man_uncommitted_kv1.commitment_signer_user_id = None;
        ret_man_uncommitted_kv1.commitment_signer_root_generation = None;
        ret_man_uncommitted_kv1.commitment_signer_roster_seq = None;
        ret_man_uncommitted_kv1.commitment_signer_device_id = None;
        ret_man_uncommitted_kv1.commitment_signature_b64 = None;
        ret_man_uncommitted_kv1.commitment_pq_signature_b64 = None;
        ret_man_uncommitted_kv1
            .capability_claim
            .claims
            .current_blob_sha256_hex = None;
        ret_man_uncommitted_kv1
            .capability_claim
            .claims
            .current_revision = None;
        let err_legacy_unpinned_wk_downgrade = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            man_bytes_v1_downgrade,
            "blob_m1_down",
            "blob_m1_down",
            &ret_man_uncommitted_kv1,
            None,
            Some(2),
            Some(&chain),
            Some(&editor_roster),
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err_legacy_unpinned_wk_downgrade.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn verify_commit_resource_blob_response_rejects_server_pin_poisoning() {
        let ws_id = WorkspaceId::new("ws_44444444-4444-4555-8666-777777777777").unwrap();
        let man_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let sha = sha256_bytes(b"staged-manifest-ciphertext");
        let sha_hex = hex::encode(sha);
        let prev_sha = sha256_bytes(b"prev-manifest-ciphertext");
        let owner_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let real_signed = sign_blob_freshness_commitment(
            UnsignedBlobFreshnessCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                resource_id: man_id.as_str().to_owned(),
                key_version: 2,
                revision: 5,
                blob_id: "blob_staged_1".to_owned(),
                blob_sha256: sha,
                prev_blob_sha256: prev_sha,
                authority_seq: 3,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: "dev_owner".to_owned(),
            },
            &owner_dsk,
        )
        .unwrap();

        let valid_signed = CommitResourceBlobResponseDto {
            workspace_id: ws_id.as_str().to_owned(),
            resource_id: man_id.as_str().to_owned(),
            current_blob_id: "blob_staged_1".to_owned(),
            current_key_version: 2,
            current_revision: Some(5),
            current_blob_sha256_hex: Some(sha_hex.clone()),
            prev_blob_sha256_hex: Some(hex::encode(prev_sha)),
            commitment_signature_algorithm: Some("ed25519".to_owned()),
            commitment_authority_seq: Some(3),
            commitment_signer_user_id: Some("usr_owner".to_owned()),
            commitment_signer_root_generation: Some(1),
            commitment_signer_roster_seq: Some(1),
            commitment_signer_device_id: Some("dev_owner".to_owned()),
            commitment_signature_b64: Some(
                BASE64_STANDARD.encode(real_signed.signature.as_bytes()),
            ),
            commitment_pq_signature_b64: None,
            updated_at: Utc::now(),
        };
        let pin = verify_commit_resource_blob_response(
            &ws_id,
            &man_id,
            &valid_signed,
            "blob_staged_1",
            2,
            5,
            &sha,
            Some(&real_signed),
        )
        .unwrap();
        assert_eq!(pin.highest_revision, 5);
        assert_eq!(pin.last_blob_sha256_hex, sha_hex);
        assert_eq!(pin.last_commitment_authority_seq, Some(3));
        assert_eq!(pin.last_key_version, Some(2));

        // Bogus u64::MAX revision poisoning -> rejected!
        let mut poisoned_rev = valid_signed.clone();
        poisoned_rev.current_revision = Some(u64::MAX);
        let err = verify_commit_resource_blob_response(
            &ws_id,
            &man_id,
            &poisoned_rev,
            "blob_staged_1",
            2,
            5,
            &sha,
            Some(&real_signed),
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        // Bogus sha256 -> rejected!
        let mut poisoned_sha = valid_signed.clone();
        poisoned_sha.current_blob_sha256_hex = Some("ff".repeat(32));
        let err = verify_commit_resource_blob_response(
            &ws_id,
            &man_id,
            &poisoned_sha,
            "blob_staged_1",
            2,
            5,
            &sha,
            Some(&real_signed),
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        // Bogus blob_id -> rejected!
        let mut poisoned_blob = valid_signed.clone();
        poisoned_blob.current_blob_id = "blob_wrong".to_owned();
        let err = verify_commit_resource_blob_response(
            &ws_id,
            &man_id,
            &poisoned_blob,
            "blob_staged_1",
            2,
            5,
            &sha,
            Some(&real_signed),
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        // Bogus authority_seq -> rejected!
        let mut poisoned_auth = valid_signed.clone();
        poisoned_auth.commitment_authority_seq = Some(999);
        let err = verify_commit_resource_blob_response(
            &ws_id,
            &man_id,
            &poisoned_auth,
            "blob_staged_1",
            2,
            5,
            &sha,
            Some(&real_signed),
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        // Legacy unsigned CAS: (None, None, None) succeeds, unexpected signed fields rejected!
        let legacy_ok = CommitResourceBlobResponseDto {
            workspace_id: ws_id.as_str().to_owned(),
            resource_id: man_id.as_str().to_owned(),
            current_blob_id: "blob_legacy_1".to_owned(),
            current_key_version: 1,
            current_revision: None,
            current_blob_sha256_hex: None,
            prev_blob_sha256_hex: None,
            commitment_signature_algorithm: None,
            commitment_authority_seq: None,
            commitment_signer_user_id: None,
            commitment_signer_root_generation: None,
            commitment_signer_roster_seq: None,
            commitment_signer_device_id: None,
            commitment_signature_b64: None,
            commitment_pq_signature_b64: None,
            updated_at: Utc::now(),
        };
        let leg_pin = verify_commit_resource_blob_response(
            &ws_id,
            &man_id,
            &legacy_ok,
            "blob_legacy_1",
            1,
            5,
            &sha,
            None,
        )
        .unwrap();
        assert_eq!(leg_pin.last_commitment_authority_seq, None);

        let mut legacy_poisoned = legacy_ok;
        legacy_poisoned.current_revision = Some(99);
        let err = verify_commit_resource_blob_response(
            &ws_id,
            &man_id,
            &legacy_poisoned,
            "blob_legacy_1",
            1,
            5,
            &sha,
            None,
        )
        .unwrap_err();
        assert!(err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn verify_fetched_blob_commitment_rejects_stale_authority_seq_before_wkek_epoch() {
        let ws_id = WorkspaceId::new("ws_55555555-5555-4666-8777-888888888888").unwrap();
        let man_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

        let owner_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let owner_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let owner_kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();

        let bob_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let bob_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let charlie_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let charlie_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let dave_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let dave_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();

        // Statement 1: Owner, Bob=Editor, Charlie=Admin, Dave=Editor (sorted by user_id).
        let auth1 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_id.as_str().to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_770_000_000,
                members: vec![
                    WorkspaceAuthorityMember {
                        user_id: "usr_bob".to_owned(),
                        role: WorkspaceAuthorityRole::Editor,
                        member_root_pk: bob_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: "usr_charlie".to_owned(),
                        role: WorkspaceAuthorityRole::Admin,
                        member_root_pk: charlie_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: "usr_dave".to_owned(),
                        role: WorkspaceAuthorityRole::Editor,
                        member_root_pk: dave_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: "usr_owner".to_owned(),
                        role: WorkspaceAuthorityRole::Owner,
                        member_root_pk: owner_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                ],
                signer_user_id: "usr_owner".to_owned(),
            },
            &owner_rsk,
        )
        .unwrap();
        let auth1_hash = hash_workspace_authority_statement(&auth1).unwrap();

        // Statement 2: Bob demoted Editor->Viewer, Charlie demoted Admin->Viewer, Dave remains Editor.
        let auth2 = sign_workspace_authority_statement(
            UnsignedWorkspaceAuthorityStatement {
                workspace_id: ws_id.as_str().to_owned(),
                authority_seq: 2,
                genesis_wk_version: 1,
                prev_hash: auth1_hash,
                issued_at: 1_770_000_100,
                members: vec![
                    WorkspaceAuthorityMember {
                        user_id: "usr_bob".to_owned(),
                        role: WorkspaceAuthorityRole::Viewer,
                        member_root_pk: bob_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: "usr_charlie".to_owned(),
                        role: WorkspaceAuthorityRole::Viewer,
                        member_root_pk: charlie_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: "usr_dave".to_owned(),
                        role: WorkspaceAuthorityRole::Editor,
                        member_root_pk: dave_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                    WorkspaceAuthorityMember {
                        user_id: "usr_owner".to_owned(),
                        role: WorkspaceAuthorityRole::Owner,
                        member_root_pk: owner_rsk.verifying_key().unwrap().as_bytes().to_vec(),
                    },
                ],
                signer_user_id: "usr_owner".to_owned(),
            },
            &owner_rsk,
        )
        .unwrap();
        let auth2_hash = hash_workspace_authority_statement(&auth2).unwrap();

        let chain = VerifiedWorkspaceAuthorityChain {
            statements: vec![auth1, auth2],
            hashes: vec![auth1_hash, auth2_hash],
            genesis_wk_version: Some(1),
        };

        let make_roster =
            |uid: &str, dev_id: &str, rsk: &Ed25519SigningKey, dsk: &Ed25519SigningKey| {
                let kem = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
                vec![
                    sign_device_roster_statement(
                        UnsignedDeviceRosterStatement {
                            user_id: uid.to_owned(),
                            root_generation: 1,
                            roster_seq: 1,
                            prev_hash: [0u8; 32],
                            issued_at: 1_770_000_000,
                            entries: vec![make_roster_entry(
                                dev_id,
                                RosterDeviceStatus::Active,
                                &kem,
                                dsk,
                                1_770_000_000,
                                None,
                            )],
                        },
                        rsk,
                    )
                    .unwrap(),
                ]
            };
        let bob_roster = make_roster("usr_bob", "dev_bob_1", &bob_rsk, &bob_dsk);
        let charlie_roster =
            make_roster("usr_charlie", "dev_charlie_1", &charlie_rsk, &charlie_dsk);
        let dave_roster = make_roster("usr_dave", "dev_dave_1", &dave_rsk, &dave_dsk);

        // Genuine Ed25519 Owner-signed WkekEpochCommitment[1] (auth_seq=1) -> WkekEpochCommitment[2] (auth_seq=2).
        let wkek1 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
        let wkek2 = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
        let rec_hash = compute_recipient_devices_hash(&[WkekRecipientDevice {
            user_id: "usr_owner".to_owned(),
            device_id: "dev_owner_1".to_owned(),
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: *owner_kem.public_key().x25519.as_bytes(),
            public_key_mlkem768: owner_kem.public_key().ml_kem_768.as_bytes().to_vec(),
            device_signing_pk: owner_dsk.verifying_key().unwrap(),
        }])
        .unwrap();
        let kc1 = compute_wkek_key_commitment(
            &wkek1,
            ws_id.as_str(),
            1,
            &[0u8; 32],
            1,
            &auth1_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let wkek_comm1 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 1,
                prev_commitment_hash: [0u8; 32],
                authority_seq: 1,
                authority_statement_hash: auth1_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc1,
                issued_at: 1_770_000_010,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_owner_1".to_owned()),
            },
            &owner_dsk,
        )
        .unwrap();
        let wkek_comm1_hash = wkek_comm1.commitment_hash().unwrap();

        let kc2 = compute_wkek_key_commitment(
            &wkek2,
            ws_id.as_str(),
            2,
            &wkek_comm1_hash,
            2,
            &auth2_hash,
            WkekWrapPosture::StrictPqHybrid,
            CipherSuite::Aes256Gcm,
            &rec_hash,
        )
        .unwrap();
        let wkek_comm2 = sign_wkek_epoch_commitment(
            UnsignedWkekEpochCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                wk_version: 2,
                prev_commitment_hash: wkek_comm1_hash,
                authority_seq: 2,
                authority_statement_hash: auth2_hash,
                wrap_posture: WkekWrapPosture::StrictPqHybrid,
                payload_cipher_suite: CipherSuite::Aes256Gcm,
                recipient_devices_hash: rec_hash,
                wkek_key_commitment: kc2,
                issued_at: 1_770_000_200,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: Some("dev_owner_1".to_owned()),
            },
            &owner_dsk,
        )
        .unwrap();
        verify_wkek_epoch_commitment(&wkek_comm2, &owner_dsk.verifying_key().unwrap()).unwrap();

        let man_rev1_bytes = b"manifest-rev1-kv1";
        let man_rev2_bytes = b"manifest-rev2-kv2-by-owner";
        let pin_rev1_kv1 = ResourceCommitmentPinV2 {
            highest_revision: 1,
            last_blob_sha256_hex: hex::encode(sha256_bytes(man_rev1_bytes)),
            last_commitment_authority_seq: Some(1),
            last_key_version: Some(1),
        };

        // Case 1: Demoted Editor->Viewer (Bob) signing manifest (kv=2, rev=3, auth_seq=1)
        // MUST fail closed with ERR_BLOB_ROLLBACK_DETECTED for pinned AND unpinned readers!
        let bob_forged_bytes = b"bob-forged-manifest-rev3-kv2";
        let ret_bob = make_signed_retrieved(
            &ws_id,
            &man_id,
            2,
            3,
            "blob_bob_forged_m3",
            bob_forged_bytes,
            sha256_bytes(man_rev2_bytes),
            1,
            "usr_bob",
            1,
            1,
            "dev_bob_1",
            &bob_dsk,
        );
        for (pin_opt, highest_wk) in [
            (Some(&pin_rev1_kv1), Some(1)),
            (None, None),
            (None, Some(2)),
        ] {
            let err = verify_fetched_blob_commitment_sync(
                &ws_id,
                &man_id,
                bob_forged_bytes,
                "blob_bob_forged_m3",
                "blob_bob_forged_m3",
                &ret_bob,
                pin_opt,
                highest_wk,
                Some(&chain),
                Some(&bob_roster),
                Some(&wkek_comm2),
                false,
                false,
            )
            .unwrap_err();
            assert!(
                err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
                "demoted Editor->Viewer citing auth_seq=1 under WKEK v2 (wc.auth_seq=2) must fail closed: {err:?}"
            );
        }

        // Case 2: Demoted Admin->Viewer (Charlie) signing manifest (kv=2, rev=2, auth_seq=1)
        // (single-step KV bump!) MUST fail closed with ERR_BLOB_ROLLBACK_DETECTED for pinned AND unpinned readers!
        let charlie_forged_bytes = b"charlie-forged-manifest-rev2-kv2";
        let ret_charlie = make_signed_retrieved(
            &ws_id,
            &man_id,
            2,
            2,
            "blob_charlie_forged_m2",
            charlie_forged_bytes,
            sha256_bytes(man_rev1_bytes),
            1,
            "usr_charlie",
            1,
            1,
            "dev_charlie_1",
            &charlie_dsk,
        );
        for (pin_opt, highest_wk) in [
            (Some(&pin_rev1_kv1), Some(1)),
            (None, None),
            (None, Some(2)),
        ] {
            let err = verify_fetched_blob_commitment_sync(
                &ws_id,
                &man_id,
                charlie_forged_bytes,
                "blob_charlie_forged_m2",
                "blob_charlie_forged_m2",
                &ret_charlie,
                pin_opt,
                highest_wk,
                Some(&chain),
                Some(&charlie_roster),
                Some(&wkek_comm2),
                false,
                false,
            )
            .unwrap_err();
            assert!(
                err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED),
                "demoted Admin->Viewer citing auth_seq=1 under WKEK v2 (wc.auth_seq=2) must fail closed: {err:?}"
            );
        }

        // Case 3: Still-Editor (Dave) signing manifest (kv=2, rev=3, auth_seq=2) with WkekEpochCommitment[2]
        // (wc.authority_seq=2) MUST SUCCEED for both pinned and unpinned readers!
        let dave_valid_bytes = b"dave-valid-manifest-rev3-kv2";
        let ret_dave = make_signed_retrieved(
            &ws_id,
            &man_id,
            2,
            3,
            "blob_dave_valid_m3",
            dave_valid_bytes,
            sha256_bytes(man_rev2_bytes),
            2,
            "usr_dave",
            1,
            1,
            "dev_dave_1",
            &dave_dsk,
        );
        for (pin_opt, highest_wk) in [
            (Some(&pin_rev1_kv1), Some(1)),
            (None, None),
            (None, Some(2)),
        ] {
            let ok = verify_fetched_blob_commitment_sync(
                &ws_id,
                &man_id,
                dave_valid_bytes,
                "blob_dave_valid_m3",
                "blob_dave_valid_m3",
                &ret_dave,
                pin_opt,
                highest_wk,
                Some(&chain),
                Some(&dave_roster),
                Some(&wkek_comm2),
                false,
                false,
            )
            .unwrap();
            assert_eq!(ok.expected_server_revision, Some(3));
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn h6_m7_m8_require_commitments_echo_validation_and_envelope_cross_checks() {
        let ws_id = WorkspaceId::new("ws_66666666-6666-4666-8666-666666666666").unwrap();
        let other_ws_id = WorkspaceId::new("ws_77777777-7777-4777-8777-777777777777").unwrap();
        let doc_id = ResourceId::new("res_doc_h6").unwrap();
        let man_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let owner_dsk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        let bytes = b"uncommitted-ciphertext";

        // H-6: require_blob_commitments=true rejects uncommitted unpinned doc & manifest.
        let mut uncommitted_doc = make_signed_retrieved(
            &ws_id,
            &doc_id,
            1,
            1,
            "blob_unc_doc",
            bytes,
            [0u8; 32],
            1,
            "usr_owner",
            1,
            1,
            "dev_owner",
            &owner_dsk,
        );
        uncommitted_doc.current_blob_sha256_hex = None;
        uncommitted_doc.prev_blob_sha256_hex = None;
        uncommitted_doc.current_revision = None;
        uncommitted_doc.commitment_signature_algorithm = None;
        uncommitted_doc.commitment_authority_seq = None;
        uncommitted_doc.commitment_signer_user_id = None;
        uncommitted_doc.commitment_signer_root_generation = None;
        uncommitted_doc.commitment_signer_roster_seq = None;
        uncommitted_doc.commitment_signer_device_id = None;
        uncommitted_doc.commitment_signature_b64 = None;
        uncommitted_doc.commitment_pq_signature_b64 = None;
        uncommitted_doc
            .capability_claim
            .claims
            .current_blob_sha256_hex = None;
        uncommitted_doc.capability_claim.claims.current_revision = None;

        // Allowed when require_blob_commitments == false
        verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            bytes,
            "blob_unc_doc",
            "blob_unc_doc",
            &uncommitted_doc,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .unwrap();

        // Rejected when require_blob_commitments == true
        let err_doc = verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            bytes,
            "blob_unc_doc",
            "blob_unc_doc",
            &uncommitted_doc,
            None,
            None,
            None,
            None,
            None,
            false,
            true,
        )
        .unwrap_err();
        assert!(err_doc.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        let mut uncommitted_man = uncommitted_doc.clone();
        uncommitted_man.resource_id = man_id.as_str().to_owned();
        uncommitted_man.capability_claim.claims.resource_id = man_id.as_str().to_owned();
        let err_man = verify_fetched_blob_commitment_sync(
            &ws_id,
            &man_id,
            bytes,
            "blob_unc_doc",
            "blob_unc_doc",
            &uncommitted_man,
            None,
            None,
            None,
            None,
            None,
            false,
            true,
        )
        .unwrap_err();
        assert!(err_man.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        // M-8: Envelope workspace_id / resource_id / key_version mismatch & doc key_version regression!
        let mut wrong_ws = uncommitted_doc.clone();
        wrong_ws.workspace_id = other_ws_id.as_str().to_owned();
        assert!(wrong_ws.verify_capability_freshness_consistency().is_err());

        let mut wrong_kv = uncommitted_doc.clone();
        wrong_kv.current_key_version = 2;
        assert!(wrong_kv.verify_capability_freshness_consistency().is_err());

        let doc_pin_kv2 = ResourceCommitmentPinV2 {
            highest_revision: 1,
            last_blob_sha256_hex: hex::encode(sha256_bytes(bytes)),
            last_commitment_authority_seq: None,
            last_key_version: Some(2),
        };
        let err_doc_kv_reg = verify_fetched_blob_commitment_sync(
            &ws_id,
            &doc_id,
            bytes,
            "blob_unc_doc",
            "blob_unc_doc",
            &uncommitted_doc,
            Some(&doc_pin_kv2),
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(err_doc_kv_reg.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // M-7: Echoed commitment signature / signer_user_id / prev_blob_sha256 mismatch rejected!
        let sha = sha256_bytes(bytes);
        let prev_sha = sha256_bytes(b"prev");
        let signed = veil_crypto::sign_blob_freshness_commitment(
            UnsignedBlobFreshnessCommitment {
                workspace_id: ws_id.as_str().to_owned(),
                resource_id: doc_id.as_str().to_owned(),
                key_version: 2,
                revision: 4,
                blob_id: "blob_m7".to_owned(),
                blob_sha256: sha,
                prev_blob_sha256: prev_sha,
                authority_seq: 2,
                signer_user_id: "usr_owner".to_owned(),
                signer_root_generation: 1,
                signer_roster_seq: 1,
                signer_device_id: "dev_owner".to_owned(),
            },
            &owner_dsk,
        )
        .unwrap();
        let valid_resp = CommitResourceBlobResponseDto {
            workspace_id: ws_id.as_str().to_owned(),
            resource_id: doc_id.as_str().to_owned(),
            current_blob_id: "blob_m7".to_owned(),
            current_key_version: 2,
            current_revision: Some(4),
            current_blob_sha256_hex: Some(hex::encode(sha)),
            prev_blob_sha256_hex: Some(hex::encode(prev_sha)),
            commitment_signature_algorithm: Some("ed25519".to_owned()),
            commitment_authority_seq: Some(2),
            commitment_signer_user_id: Some("usr_owner".to_owned()),
            commitment_signer_root_generation: Some(1),
            commitment_signer_roster_seq: Some(1),
            commitment_signer_device_id: Some("dev_owner".to_owned()),
            commitment_signature_b64: Some(BASE64_STANDARD.encode(signed.signature.as_bytes())),
            commitment_pq_signature_b64: None,
            updated_at: Utc::now(),
        };
        verify_commit_resource_blob_response(
            &ws_id,
            &doc_id,
            &valid_resp,
            "blob_m7",
            2,
            4,
            &sha,
            Some(&signed),
        )
        .unwrap();

        let mut bad_sig = valid_resp.clone();
        bad_sig.commitment_signature_b64 = Some(BASE64_STANDARD.encode([0x55u8; 64]));
        assert!(
            verify_commit_resource_blob_response(
                &ws_id,
                &doc_id,
                &bad_sig,
                "blob_m7",
                2,
                4,
                &sha,
                Some(&signed),
            )
            .unwrap_err()
            .has_error_code(ERR_BLOB_ROLLBACK_DETECTED)
        );

        let mut bad_signer = valid_resp.clone();
        bad_signer.commitment_signer_user_id = Some("usr_attacker".to_owned());
        assert!(
            verify_commit_resource_blob_response(
                &ws_id,
                &doc_id,
                &bad_signer,
                "blob_m7",
                2,
                4,
                &sha,
                Some(&signed),
            )
            .unwrap_err()
            .has_error_code(ERR_BLOB_ROLLBACK_DETECTED)
        );

        let mut bad_prev = valid_resp;
        bad_prev.prev_blob_sha256_hex = Some("00".repeat(32));
        assert!(
            verify_commit_resource_blob_response(
                &ws_id,
                &doc_id,
                &bad_prev,
                "blob_m7",
                2,
                4,
                &sha,
                Some(&signed),
            )
            .unwrap_err()
            .has_error_code(ERR_BLOB_ROLLBACK_DETECTED)
        );
    }
}
