//! Owner-only per-account root identity & device roster pin store persisted at
//! `<config-dir>/identity_pins.json` (ADR-005 §3.1.4).
//!
//! # Security Guarantees
//! - Persisted atomically with `0o600` (Unix) / protected owner DACL (Windows) and loaded strictly
//!   with `O_NOFOLLOW` + bounded size checks.
//! - Prefers `WorkspaceAuthorityStatement`-committed `RPK_u` over blind TOFU.
//! - Enforces strict Ed25519 `verify_strict` signature validation, monotonic `roster_seq`
//!   progression, equivocation detection, anti-stripping (refusing downgrade to unsigned mode once
//!   pinned), and monotonic per-device `device_kem_floors` (`x25519-mlkem768 -> x25519` rejected).
//! - All public key and digest equality checks run in constant time (`constant_time_eq_digest` /
//!   `ring::constant_time::verify_slices_are_equal`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use veil_core::{DEVICE_KEY_ALGORITHM_X25519, DEVICE_KEY_ALGORITHM_X25519_MLKEM768, UserId};
use veil_crypto::{
    CryptoError, DeviceRosterEntry, DeviceRosterStatement, ED25519_PUBLIC_KEY_LEN,
    Ed25519VerifyingKey, RosterDeviceStatus, RosterKemAlgorithm, SigningAlgorithm,
    X25519_PUBLIC_KEY_LEN, constant_time_eq_digest, hash_device_roster_statement, sha256_digest,
    verify_device_roster_statement, verify_device_roster_transition,
};

use crate::client::{
    AccountRootIdentitySummaryDto, DeviceKeyDto, DeviceRosterStatementDto, UserDevicePublicKeyDto,
};
use crate::error::{
    CliError, ERR_DEVICE_ROSTER_EQUIVOCATION, ERR_DEVICE_ROSTER_ROLLBACK,
    ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH,
};
use crate::session::{
    SessionStore, ensure_secure_dir, normalize_server_url, read_secure_file_nofollow_bounded,
    write_secure_file_atomic,
};

/// Filename storing pinned account root identities & verified device roster state.
pub const IDENTITY_PINS_FILENAME: &str = "identity_pins.json";

/// Schema version for `<config-dir>/identity_pins.json` (ADR-005 §3.1.4).
pub const IDENTITY_PINS_SCHEMA_VERSION: u16 = 1;

/// Hard upper bound on serialized `identity_pins.json` size read from disk.
const MAX_IDENTITY_PINS_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Trust provenance level for a pinned account root public key (`RPK_u`).
///
/// Ordered strictly from weakest to strongest (`Tofu < WorkspaceAuthority < ExplicitVerified`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityTrustLevel {
    /// Trust-on-first-use pin established on initial contact outside signed workspace authority.
    Tofu,
    /// Pin anchored by a verified `WorkspaceAuthorityStatement` signed by an Owner/Admin.
    WorkspaceAuthority,
    /// Pin explicitly verified out-of-band (fingerprint / SAS) by the local user.
    ExplicitVerified,
}

impl IdentityTrustLevel {
    /// Returns the canonical lowercase `snake_case` trust level label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tofu => "tofu",
            Self::WorkspaceAuthority => "workspace_authority",
            Self::ExplicitVerified => "explicit_verified",
        }
    }
}

/// Pinned root identity and monotonic device roster verification state for a single
/// `(normalized_server_url, user_id)` pair (ADR-005 §3.1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityPin {
    /// Pinned root key generation (`>= 1` once any roster/explicit pin observed; `0` allowed
    /// ONLY when pre-pinned from a `WorkspaceAuthorityStatement` prior to first roster fetch).
    pub root_generation: u64,
    /// Root signing algorithm (`"ed25519"` in Phase 1; reserved `"ed25519-mldsa65"`).
    pub root_signing_alg: String,
    /// Standard Base64-encoded 32-byte Ed25519 root public key (`RPK_u`).
    pub root_public_key_b64: String,
    /// Highest verified `roster_seq` in `root_generation` (`0` before first roster fetch).
    pub last_verified_roster_seq: u64,
    /// 64-char lowercase hex hash of `last_verified_roster_seq` (`None` iff `last_verified_roster_seq == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified_roster_hash_hex: Option<String>,
    /// Monotonic per-device KEM algorithm floor (`device_id -> "x25519" | "x25519-mlkem768"`).
    #[serde(default)]
    pub device_kem_floors: BTreeMap<String, String>,
    /// Trust provenance (`tofu` < `workspace_authority` < `explicit_verified`).
    pub trust_level: IdentityTrustLevel,
    /// Initial pin creation timestamp.
    pub pinned_at: DateTime<Utc>,
    /// Most recent pin update timestamp.
    pub updated_at: DateTime<Utc>,
}

impl IdentityPin {
    /// Decodes and validates the pinned 32-byte Ed25519 verifying key (`RPK_u`).
    pub fn verifying_key(&self) -> Result<Ed25519VerifyingKey, CliError> {
        let raw = BASE64_STANDARD
            .decode(self.root_public_key_b64.trim())
            .map_err(|_| {
                CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    "pinned root_public_key_b64 is not valid Base64",
                )
            })?;
        Ed25519VerifyingKey::try_from_slice(&raw).map_err(|err| {
            CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!("pinned root public key is invalid: {err}"),
            )
        })
    }

    /// Decodes the pinned 32-byte `last_verified_roster_hash_hex` if present.
    pub fn last_verified_roster_hash(&self) -> Result<Option<[u8; 32]>, CliError> {
        match &self.last_verified_roster_hash_hex {
            None => Ok(None),
            Some(hex_str) => {
                let bytes = hex::decode(hex_str.trim()).map_err(|_| {
                    CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        "pinned last_verified_roster_hash_hex is not valid hex",
                    )
                })?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        "pinned last_verified_roster_hash_hex must be 32 bytes",
                    )
                })?;
                Ok(Some(arr))
            }
        }
    }
}

/// Verified outcome returned after checking a user's signed `DeviceRosterStatement` chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRosterOutcome {
    /// Updated (or confirmed) [`IdentityPin`] state for this user.
    pub pin: IdentityPin,
    /// Latest verified signed [`DeviceRosterStatement`] head.
    pub head: DeviceRosterStatement,
    /// Canonical 32-byte hash of `head`.
    pub head_hash: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityPinsFile {
    schema_version: u16,
    pins: BTreeMap<String, IdentityPin>,
}

impl Default for IdentityPinsFile {
    fn default() -> Self {
        Self {
            schema_version: IDENTITY_PINS_SCHEMA_VERSION,
            pins: BTreeMap::new(),
        }
    }
}

/// In-memory snapshot of `identity_pins.json` usable in zero-disk-I/O async/sync verification
/// phases (so `veil-desktop` can load/save strictly inside `tokio::task::spawn_blocking`).
#[derive(Debug, Clone, Default)]
pub struct IdentityPinsSnapshot {
    file: IdentityPinsFile,
    dirty: bool,
}

impl IdentityPinsSnapshot {
    /// Returns `true` if any pin has been inserted or mutated since loading.
    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Looks up the pinned [`IdentityPin`] for `(server_url, user_id)`.
    pub fn get_pin(
        &self,
        server_url: &str,
        user_id: &UserId,
    ) -> Result<Option<&IdentityPin>, CliError> {
        let key = pin_key(server_url, user_id)?;
        Ok(self.file.pins.get(&key))
    }

    /// Explicitly pins `(user_id, root_pk)` after verifying `SHA-256(root_pk) == expected_fingerprint_hex`
    /// in constant time (ADR-005 §3.1.4 / `veil identity pin`).
    #[allow(clippy::too_many_arguments)]
    pub fn pin_explicit(
        &mut self,
        server_url: &str,
        user_id: &UserId,
        root_generation: u64,
        sig_alg: SigningAlgorithm,
        root_pk: &Ed25519VerifyingKey,
        expected_fingerprint_hex: &str,
        now: DateTime<Utc>,
    ) -> Result<IdentityPin, CliError> {
        sig_alg.ensure_phase1_supported()?;
        if root_generation == 0 {
            return Err(CliError::InvalidInput(
                "root_generation must be >= 1 for explicit identity pin".to_owned(),
            ));
        }

        let expected_fp = decode_fingerprint_hex_32(expected_fingerprint_hex)?;
        let actual_fp = sha256_digest(root_pk.as_bytes());
        if !constant_time_eq_digest(&expected_fp, &actual_fp) {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "root public key fingerprint for `{user_id}` does not match expected out-of-band fingerprint"
                ),
            ));
        }

        let key = pin_key(server_url, user_id)?;
        let root_public_key_b64 = BASE64_STANDARD.encode(root_pk.as_bytes());

        let updated = if let Some(existing) = self.file.pins.get(&key) {
            if existing.root_generation > 0 && root_generation < existing.root_generation {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "refusing to roll back root_generation for `{user_id}` from {} to {root_generation}",
                        existing.root_generation
                    ),
                ));
            }
            let existing_vk = existing.verifying_key()?;
            let same_key = constant_time_eq_digest(existing_vk.as_bytes(), root_pk.as_bytes());
            let same_gen =
                existing.root_generation == 0 || existing.root_generation == root_generation;
            if same_key && same_gen {
                IdentityPin {
                    root_generation,
                    root_signing_alg: sig_alg.as_str().to_owned(),
                    root_public_key_b64,
                    last_verified_roster_seq: existing.last_verified_roster_seq,
                    last_verified_roster_hash_hex: existing.last_verified_roster_hash_hex.clone(),
                    device_kem_floors: existing.device_kem_floors.clone(),
                    trust_level: IdentityTrustLevel::ExplicitVerified,
                    pinned_at: existing.pinned_at,
                    updated_at: now,
                }
            } else {
                // Explicit out-of-band re-trust (e.g. after admin break-glass `root/reset`):
                // reset roster sequence for the new generation while preserving monotonic PQ floors!
                IdentityPin {
                    root_generation,
                    root_signing_alg: sig_alg.as_str().to_owned(),
                    root_public_key_b64,
                    last_verified_roster_seq: 0,
                    last_verified_roster_hash_hex: None,
                    device_kem_floors: existing.device_kem_floors.clone(),
                    trust_level: IdentityTrustLevel::ExplicitVerified,
                    pinned_at: existing.pinned_at,
                    updated_at: now,
                }
            }
        } else {
            IdentityPin {
                root_generation,
                root_signing_alg: sig_alg.as_str().to_owned(),
                root_public_key_b64,
                last_verified_roster_seq: 0,
                last_verified_roster_hash_hex: None,
                device_kem_floors: BTreeMap::new(),
                trust_level: IdentityTrustLevel::ExplicitVerified,
                pinned_at: now,
                updated_at: now,
            }
        };

        self.file.pins.insert(key, updated.clone());
        self.dirty = true;
        Ok(updated)
    }

    /// Pins or confirms `(user_id, member_root_pk)` anchored by a verified
    /// `WorkspaceAuthorityStatement`, taking strict precedence over blind TOFU.
    pub fn pin_from_workspace_authority(
        &mut self,
        server_url: &str,
        user_id: &UserId,
        sig_alg: SigningAlgorithm,
        member_root_pk: &Ed25519VerifyingKey,
        now: DateTime<Utc>,
    ) -> Result<IdentityPin, CliError> {
        sig_alg.ensure_phase1_supported()?;
        let key = pin_key(server_url, user_id)?;
        let root_public_key_b64 = BASE64_STANDARD.encode(member_root_pk.as_bytes());

        let updated = if let Some(existing) = self.file.pins.get(&key) {
            let existing_vk = existing.verifying_key()?;
            if !constant_time_eq_digest(existing_vk.as_bytes(), member_root_pk.as_bytes()) {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "workspace authority root public key for `{user_id}` conflicts with locally pinned identity key"
                    ),
                ));
            }
            let next_trust = existing
                .trust_level
                .max(IdentityTrustLevel::WorkspaceAuthority);
            if next_trust == existing.trust_level {
                return Ok(existing.clone());
            }
            let mut next = existing.clone();
            next.trust_level = next_trust;
            next.updated_at = now;
            next
        } else {
            IdentityPin {
                root_generation: 0,
                root_signing_alg: sig_alg.as_str().to_owned(),
                root_public_key_b64,
                last_verified_roster_seq: 0,
                last_verified_roster_hash_hex: None,
                device_kem_floors: BTreeMap::new(),
                trust_level: IdentityTrustLevel::WorkspaceAuthority,
                pinned_at: now,
                updated_at: now,
            }
        };

        self.file.pins.insert(key, updated.clone());
        self.dirty = true;
        Ok(updated)
    }

    /// Strictly verifies a non-empty ordered slice of `DeviceRosterStatement`s for `user_id`,
    /// checks `authority_pinned_root_pk` precedence, enforces local pin monotonicity,
    /// equivocation checks, and `device_kem_floors`, and stages the updated pin in memory.
    #[allow(clippy::too_many_lines)]
    pub fn verify_and_update_roster_chain(
        &mut self,
        server_url: &str,
        user_id: &UserId,
        statements: &[DeviceRosterStatement],
        authority_pinned_root_pk: Option<&Ed25519VerifyingKey>,
        now: DateTime<Utc>,
    ) -> Result<VerifiedRosterOutcome, CliError> {
        if statements.is_empty() {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!("server returned empty device roster statement list for `{user_id}`"),
            ));
        }

        // 1. Validate every statement's ownership, strict Ed25519 signature, and adjacent links.
        let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(statements.len());
        for (idx, stmt) in statements.iter().enumerate() {
            if stmt.user_id != user_id.as_str() {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!(
                        "device roster statement user_id `{}` does not match expected `{user_id}`",
                        stmt.user_id
                    ),
                ));
            }
            let stmt_hash = verify_device_roster_statement(stmt).map_err(|err| {
                CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!("device roster statement signature/format verification failed: {err}"),
                )
            })?;
            if idx > 0 {
                let prev = &statements[idx - 1];
                verify_device_roster_transition(Some(prev), stmt)
                    .map_err(|err| map_roster_transition_error(prev, stmt, &err))?;
            }
            hashes.push(stmt_hash);
        }

        let first = &statements[0];
        let head_idx = statements.len() - 1;
        let head = &statements[head_idx];
        let head_hash = hashes[head_idx];

        let head_vk = Ed25519VerifyingKey::try_from_slice(&head.root_pk).map_err(|err| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!("device roster head root_pk is invalid: {err}"),
            )
        })?;

        // 2. Enforce WorkspaceAuthorityStatement precedence over blind TOFU.
        if let Some(auth_vk) = authority_pinned_root_pk
            && !constant_time_eq_digest(head_vk.as_bytes(), auth_vk.as_bytes())
        {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "device roster root public key for `{user_id}` does not match WorkspaceAuthorityStatement member_root_pk"
                ),
            ));
        }

        // 3. Verify continuity, rollback, equivocation, and generation binding against local pin.
        let key = pin_key(server_url, user_id)?;
        let existing_opt = self.file.pins.get(&key).cloned();

        let (mut floors, trust_level, pinned_at) = if let Some(ref existing) = existing_opt {
            if existing.root_generation > 0 && head.root_generation != existing.root_generation {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "root_generation mismatch for `{user_id}`: pinned {}, server returned {} (re-verify out-of-band with `veil identity pin`)",
                        existing.root_generation, head.root_generation
                    ),
                ));
            }
            let existing_vk = existing.verifying_key()?;
            if !constant_time_eq_digest(head_vk.as_bytes(), existing_vk.as_bytes()) {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "root public key mismatch for `{user_id}` against local IdentityPinStore"
                    ),
                ));
            }

            if head.roster_seq < existing.last_verified_roster_seq {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_ROLLBACK,
                    format!(
                        "device roster rollback detected for `{user_id}`: pinned seq {}, server returned seq {}",
                        existing.last_verified_roster_seq, head.roster_seq
                    ),
                ));
            }

            if existing.last_verified_roster_seq == 0 {
                if first.roster_seq != 1 || !constant_time_eq_digest(&first.prev_hash, &[0u8; 32]) {
                    return Err(CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        format!(
                            "initial device roster chain for `{user_id}` must start at roster_seq 1 with zero prev_hash (got seq {})",
                            first.roster_seq
                        ),
                    ));
                }
            } else {
                let existing_hash = existing.last_verified_roster_hash()?.ok_or_else(|| {
                    CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        "local identity pin missing last_verified_roster_hash_hex for non-zero seq",
                    )
                })?;

                if head.roster_seq == existing.last_verified_roster_seq {
                    if !constant_time_eq_digest(&head_hash, &existing_hash) {
                        return Err(CliError::security_code(
                            ERR_DEVICE_ROSTER_EQUIVOCATION,
                            format!(
                                "device roster equivocation detected for `{user_id}` at seq {}: hash conflicts with local pin",
                                head.roster_seq
                            ),
                        ));
                    }
                } else if first.roster_seq == existing.last_verified_roster_seq.saturating_add(1) {
                    if !constant_time_eq_digest(&first.prev_hash, &existing_hash) {
                        return Err(CliError::security_code(
                            ERR_DEVICE_ROSTER_EQUIVOCATION,
                            format!(
                                "device roster equivocation detected for `{user_id}` at seq {}: prev_hash does not link to pinned seq {}",
                                first.roster_seq, existing.last_verified_roster_seq
                            ),
                        ));
                    }
                } else if first.roster_seq <= existing.last_verified_roster_seq {
                    let pin_idx =
                        usize::try_from(existing.last_verified_roster_seq - first.roster_seq)
                            .map_err(|_| {
                                CliError::security_code(
                                    ERR_DEVICE_ROSTER_UNVERIFIED,
                                    "device roster sequence offset overflow",
                                )
                            })?;
                    let Some(pinned_stmt_hash) = hashes.get(pin_idx) else {
                        return Err(CliError::security_code(
                            ERR_DEVICE_ROSTER_UNVERIFIED,
                            "device roster chain did not cover locally pinned roster_seq",
                        ));
                    };
                    if !constant_time_eq_digest(pinned_stmt_hash, &existing_hash) {
                        return Err(CliError::security_code(
                            ERR_DEVICE_ROSTER_EQUIVOCATION,
                            format!(
                                "device roster equivocation detected for `{user_id}` at historical pinned seq {}",
                                existing.last_verified_roster_seq
                            ),
                        ));
                    }
                } else {
                    return Err(CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        format!(
                            "device roster sequence gap for `{user_id}`: pinned seq {}, server delta starts at seq {}",
                            existing.last_verified_roster_seq, first.roster_seq
                        ),
                    ));
                }
            }

            let next_trust = if authority_pinned_root_pk.is_some() {
                existing
                    .trust_level
                    .max(IdentityTrustLevel::WorkspaceAuthority)
            } else {
                existing.trust_level
            };
            (
                existing.device_kem_floors.clone(),
                next_trust,
                existing.pinned_at,
            )
        } else {
            // First contact: MUST verify full chain starting at genesis roster_seq == 1.
            if first.roster_seq != 1 || !constant_time_eq_digest(&first.prev_hash, &[0u8; 32]) {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!(
                        "first-contact device roster chain for `{user_id}` must begin at roster_seq 1 with zero prev_hash (got seq {})",
                        first.roster_seq
                    ),
                ));
            }
            let trust = if authority_pinned_root_pk.is_some() {
                IdentityTrustLevel::WorkspaceAuthority
            } else {
                IdentityTrustLevel::Tofu
            };
            (BTreeMap::new(), trust, now)
        };

        // 4. Enforce monotonic anti-PQ-downgrade `device_kem_floors` across every statement.
        for stmt in statements {
            for entry in &stmt.entries {
                enforce_and_update_kem_floor(&mut floors, entry)?;
            }
        }

        let updated_pin = IdentityPin {
            root_generation: head.root_generation,
            root_signing_alg: head.signature_algorithm.as_str().to_owned(),
            root_public_key_b64: BASE64_STANDARD.encode(&head.root_pk),
            last_verified_roster_seq: head.roster_seq,
            last_verified_roster_hash_hex: Some(hex::encode(head_hash)),
            device_kem_floors: floors,
            trust_level,
            pinned_at,
            updated_at: now,
        };

        let unchanged = existing_opt.as_ref().is_some_and(|prev| {
            prev.root_generation == updated_pin.root_generation
                && prev.root_signing_alg == updated_pin.root_signing_alg
                && prev.root_public_key_b64 == updated_pin.root_public_key_b64
                && prev.last_verified_roster_seq == updated_pin.last_verified_roster_seq
                && prev.last_verified_roster_hash_hex == updated_pin.last_verified_roster_hash_hex
                && prev.device_kem_floors == updated_pin.device_kem_floors
                && prev.trust_level == updated_pin.trust_level
                && prev.pinned_at == updated_pin.pinned_at
        });

        let final_pin = if unchanged {
            existing_opt.unwrap_or(updated_pin)
        } else {
            self.file.pins.insert(key, updated_pin.clone());
            self.dirty = true;
            updated_pin
        };

        Ok(VerifiedRosterOutcome {
            pin: final_pin,
            head: head.clone(),
            head_hash,
        })
    }

    /// Verifies the signed roster metadata returned by `GET /v1/devices` or
    /// `GET /v1/users/{uid}/devices/public-keys`, enforcing anti-stripping, empty-delta head
    /// validation, and root-generation consistency.
    ///
    /// Returns:
    /// - `Ok(None)` ONLY when the target account is legitimately unbootstrapped (`root_identity == None`)
    ///   AND neither `IdentityPinStore` nor `authority_pinned_root_pk` pins an identity key for `user_id`.
    /// - `Ok(Some(outcome))` when the signed roster chain verified and updated the snapshot.
    /// - `Err(CliError)` fail-closed on any stripping, mismatch, rollback, equivocation, or invalid signature.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn verify_server_roster_response(
        &mut self,
        server_url: &str,
        user_id: &UserId,
        root_identity: Option<&AccountRootIdentitySummaryDto>,
        roster_statement: Option<&DeviceRosterStatementDto>,
        roster_statements: &[DeviceRosterStatementDto],
        authority_pinned_root_pk: Option<&Ed25519VerifyingKey>,
        now: DateTime<Utc>,
    ) -> Result<Option<VerifiedRosterOutcome>, CliError> {
        let existing_pin = self.get_pin(server_url, user_id)?.cloned();

        let Some(root_summary) = root_identity else {
            if existing_pin.is_some() || authority_pinned_root_pk.is_some() {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "server omitted root_identity for already-pinned user `{user_id}` (anti-stripping check failed)"
                    ),
                ));
            }
            if roster_statement.is_some() || !roster_statements.is_empty() {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!(
                        "server returned device roster statements without root_identity for `{user_id}`"
                    ),
                ));
            }
            return Ok(None);
        };

        if root_summary.user_id != user_id.as_str() {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "server root_identity user_id `{}` does not match expected `{user_id}`",
                    root_summary.user_id
                ),
            ));
        }

        let summary_sig_alg = SigningAlgorithm::from_str_name(&root_summary.signature_algorithm)
            .map_err(|err| {
                CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "server root_identity for `{user_id}` has invalid signature_algorithm `{}`: {err}",
                        root_summary.signature_algorithm
                    ),
                )
            })?;
        summary_sig_alg.ensure_phase1_supported().map_err(|err| {
            CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "server root_identity for `{user_id}` uses unsupported signature_algorithm `{}`: {err}",
                    root_summary.signature_algorithm
                ),
            )
        })?;
        if root_summary.pq_signing_pk_b64.is_some() {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "server root_identity for `{user_id}` includes unexpected pq_signing_pk_b64 for Phase-1 `{}`",
                    summary_sig_alg.as_str()
                ),
            ));
        }

        let summary_vk_bytes = BASE64_STANDARD
            .decode(root_summary.root_public_key_b64.trim())
            .map_err(|_| {
                CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    "server root_identity root_public_key_b64 is invalid Base64",
                )
            })?;
        let summary_vk = Ed25519VerifyingKey::try_from_slice(&summary_vk_bytes).map_err(|err| {
            CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!("server root_identity public key is invalid: {err}"),
            )
        })?;

        if let Some(auth_vk) = authority_pinned_root_pk
            && !constant_time_eq_digest(summary_vk.as_bytes(), auth_vk.as_bytes())
        {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "server root_identity public key for `{user_id}` conflicts with WorkspaceAuthorityStatement"
                ),
            ));
        }
        if let Some(ref pin) = existing_pin {
            if pin.root_generation > 0 && root_summary.root_generation != pin.root_generation {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "server root_generation {} for `{user_id}` conflicts with locally pinned generation {}",
                        root_summary.root_generation, pin.root_generation
                    ),
                ));
            }
            let pin_vk = pin.verifying_key()?;
            if !constant_time_eq_digest(summary_vk.as_bytes(), pin_vk.as_bytes()) {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "server root_identity public key for `{user_id}` conflicts with local IdentityPinStore"
                    ),
                ));
            }
        }

        // Decode candidate statements uniformly across both non-empty and empty-delta branches
        // BEFORE mutating `self` in `verify_and_update_roster_chain`.
        let candidate_stmts: Vec<DeviceRosterStatement> = if !roster_statements.is_empty() {
            let mut decoded = Vec::with_capacity(roster_statements.len());
            for dto in roster_statements {
                decoded.push(dto.to_statement()?);
            }
            if let Some(head_dto) = roster_statement {
                let decoded_head = head_dto.to_statement()?;
                if decoded.last() != Some(&decoded_head) {
                    return Err(CliError::security_code(
                        ERR_DEVICE_ROSTER_EQUIVOCATION,
                        format!(
                            "server roster_statement head conflicts with last entry of roster_statements for `{user_id}`"
                        ),
                    ));
                }
            }
            decoded
        } else if let Some(head_dto) = roster_statement {
            // Empty delta case: client sent `since_roster_seq == head.roster_seq`, server returned head only.
            vec![head_dto.to_statement()?]
        } else {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "user `{user_id}` has a registered root identity (generation {}, current_roster_seq {}) but no verified device roster statement",
                    root_summary.root_generation, root_summary.current_roster_seq
                ),
            ));
        };

        let head = candidate_stmts.last().ok_or_else(|| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!("server returned empty device roster candidate list for `{user_id}`"),
            )
        })?;

        // Uniform root_summary cross-checks strictly BEFORE `verify_and_update_roster_chain`
        // so `self.file.pins` and `self.dirty` are NEVER mutated on any error!
        if head.signature_algorithm != summary_sig_alg {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "device roster statement signature_algorithm `{}` does not match root_identity `{}` for `{user_id}`",
                    head.signature_algorithm.as_str(),
                    summary_sig_alg.as_str()
                ),
            ));
        }
        let head_vk = Ed25519VerifyingKey::try_from_slice(&head.root_pk).map_err(|_| {
            CliError::security_code(ERR_DEVICE_ROSTER_UNVERIFIED, "invalid roster head root_pk")
        })?;
        if head.root_generation != root_summary.root_generation
            || !constant_time_eq_digest(head_vk.as_bytes(), summary_vk.as_bytes())
        {
            return Err(CliError::security_code(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "device roster statement root identity does not match root_identity summary for `{user_id}`"
                ),
            ));
        }
        if let Some(ref pin) = existing_pin {
            if head.roster_seq < pin.last_verified_roster_seq {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_ROLLBACK,
                    format!(
                        "device roster rollback detected for `{user_id}`: pinned seq {}, server returned seq {}",
                        pin.last_verified_roster_seq, head.roster_seq
                    ),
                ));
            }
            if root_summary.current_roster_seq < pin.last_verified_roster_seq {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_ROLLBACK,
                    format!(
                        "server root_identity current_roster_seq rollback detected for `{user_id}`: pinned seq {}, server summary seq {}",
                        pin.last_verified_roster_seq, root_summary.current_roster_seq
                    ),
                ));
            }
        }
        if head.roster_seq == 0 || head.roster_seq != root_summary.current_roster_seq {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "device roster head seq {} does not match root_identity current_roster_seq {} for `{user_id}`",
                    head.roster_seq, root_summary.current_roster_seq
                ),
            ));
        }
        let head_hash = hash_device_roster_statement(head).map_err(|err| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!("failed to hash device roster head statement for `{user_id}`: {err}"),
            )
        })?;
        let summary_hash_hex =
            root_summary
                .current_roster_hash_hex
                .as_deref()
                .ok_or_else(|| {
                    CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        format!(
                            "server root_identity omitted current_roster_hash_hex for `{user_id}` at current_roster_seq {}",
                            root_summary.current_roster_seq
                        ),
                    )
                })?;
        let summary_hash = decode_hex_digest_32(
            summary_hash_hex,
            ERR_DEVICE_ROSTER_UNVERIFIED,
            "server root_identity current_roster_hash_hex",
        )?;
        if !constant_time_eq_digest(&head_hash, &summary_hash) {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_EQUIVOCATION,
                format!(
                    "device roster head hash conflicts with root_identity current_roster_hash_hex for `{user_id}` at seq {}",
                    head.roster_seq
                ),
            ));
        }

        let outcome = self.verify_and_update_roster_chain(
            server_url,
            user_id,
            &candidate_stmts,
            authority_pinned_root_pk,
            now,
        )?;
        Ok(Some(outcome))
    }
}

/// Disk-backed owner-only manager for `<config-dir>/identity_pins.json`.
#[derive(Debug, Clone)]
pub struct IdentityPinStore {
    path: PathBuf,
}

impl IdentityPinStore {
    /// Creates an [`IdentityPinStore`] anchored beneath `session_store.config_dir()`.
    #[must_use]
    pub fn from_session_store(session_store: &SessionStore) -> Self {
        Self {
            path: session_store.config_dir().join(IDENTITY_PINS_FILENAME),
        }
    }

    /// Creates an [`IdentityPinStore`] targeting an explicit file path.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Returns the filesystem path of `identity_pins.json`.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads `identity_pins.json` into an [`IdentityPinsSnapshot`] with `O_NOFOLLOW` + bounded
    /// size validation, returning an empty snapshot if the file does not yet exist.
    pub fn load_snapshot(&self) -> Result<IdentityPinsSnapshot, CliError> {
        let Some(raw) =
            read_secure_file_nofollow_bounded(&self.path, MAX_IDENTITY_PINS_FILE_BYTES)?
        else {
            return Ok(IdentityPinsSnapshot::default());
        };
        let file: IdentityPinsFile = serde_json::from_slice(raw.as_slice()).map_err(|_| {
            CliError::Serialization("local identity pins file is malformed".to_owned())
        })?;
        if file.schema_version != IDENTITY_PINS_SCHEMA_VERSION {
            return Err(CliError::Config(format!(
                "unsupported local identity pins schema_version {} (expected {IDENTITY_PINS_SCHEMA_VERSION})",
                file.schema_version
            )));
        }
        Ok(IdentityPinsSnapshot { file, dirty: false })
    }

    /// Atomically persists `snapshot` to `identity_pins.json` with `0o600` (Unix) / protected
    /// owner DACL (Windows). Callers may check `snapshot.is_dirty()` to skip redundant writes.
    pub fn save_snapshot(&self, snapshot: &IdentityPinsSnapshot) -> Result<(), CliError> {
        if let Some(parent) = self.path.parent() {
            ensure_secure_dir(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(&snapshot.file).map_err(|_| {
            CliError::Serialization("failed to encode local identity pins".to_owned())
        })?;
        write_secure_file_atomic(&self.path, &bytes)
    }

    /// Looks up the pinned [`IdentityPin`] for `(server_url, user_id)`.
    pub fn get_pin(
        &self,
        server_url: &str,
        user_id: &UserId,
    ) -> Result<Option<IdentityPin>, CliError> {
        let snapshot = self.load_snapshot()?;
        Ok(snapshot.get_pin(server_url, user_id)?.cloned())
    }

    /// Explicitly pins `(user_id, root_pk)` after constant-time SHA-256 fingerprint verification
    /// and atomically persists `identity_pins.json`.
    #[allow(clippy::too_many_arguments)]
    pub fn pin_explicit(
        &self,
        server_url: &str,
        user_id: &UserId,
        root_generation: u64,
        sig_alg: SigningAlgorithm,
        root_pk: &Ed25519VerifyingKey,
        expected_fingerprint_hex: &str,
        now: DateTime<Utc>,
    ) -> Result<IdentityPin, CliError> {
        let mut snapshot = self.load_snapshot()?;
        let pin = snapshot.pin_explicit(
            server_url,
            user_id,
            root_generation,
            sig_alg,
            root_pk,
            expected_fingerprint_hex,
            now,
        )?;
        self.save_snapshot(&snapshot)?;
        Ok(pin)
    }

    /// Pins `(user_id, member_root_pk)` from a verified `WorkspaceAuthorityStatement` and
    /// atomically persists `identity_pins.json` when updated.
    pub fn pin_from_workspace_authority(
        &self,
        server_url: &str,
        user_id: &UserId,
        sig_alg: SigningAlgorithm,
        member_root_pk: &Ed25519VerifyingKey,
        now: DateTime<Utc>,
    ) -> Result<IdentityPin, CliError> {
        let mut snapshot = self.load_snapshot()?;
        let pin = snapshot.pin_from_workspace_authority(
            server_url,
            user_id,
            sig_alg,
            member_root_pk,
            now,
        )?;
        if snapshot.is_dirty() {
            self.save_snapshot(&snapshot)?;
        }
        Ok(pin)
    }

    /// Verifies a signed `DeviceRosterStatement` chain and atomically persists updated pins.
    pub fn verify_and_update_roster_chain(
        &self,
        server_url: &str,
        user_id: &UserId,
        statements: &[DeviceRosterStatement],
        authority_pinned_root_pk: Option<&Ed25519VerifyingKey>,
        now: DateTime<Utc>,
    ) -> Result<VerifiedRosterOutcome, CliError> {
        let mut snapshot = self.load_snapshot()?;
        let outcome = snapshot.verify_and_update_roster_chain(
            server_url,
            user_id,
            statements,
            authority_pinned_root_pk,
            now,
        )?;
        if snapshot.is_dirty() {
            self.save_snapshot(&snapshot)?;
        }
        Ok(outcome)
    }

    /// Verifies server roster response metadata and atomically persists updated pins.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_server_roster_response(
        &self,
        server_url: &str,
        user_id: &UserId,
        root_identity: Option<&AccountRootIdentitySummaryDto>,
        roster_statement: Option<&DeviceRosterStatementDto>,
        roster_statements: &[DeviceRosterStatementDto],
        authority_pinned_root_pk: Option<&Ed25519VerifyingKey>,
        now: DateTime<Utc>,
    ) -> Result<Option<VerifiedRosterOutcome>, CliError> {
        let mut snapshot = self.load_snapshot()?;
        let outcome = snapshot.verify_server_roster_response(
            server_url,
            user_id,
            root_identity,
            roster_statement,
            roster_statements,
            authority_pinned_root_pk,
            now,
        )?;
        if snapshot.is_dirty() {
            self.save_snapshot(&snapshot)?;
        }
        Ok(outcome)
    }
}

/// Directory device view shared across `DeviceKeyDto` (`GET /v1/devices`) and
/// `UserDevicePublicKeyDto` (`GET /v1/users/{uid}/devices/public-keys`).
#[derive(Debug, Clone, Copy)]
pub struct DirectoryDeviceView<'a> {
    pub device_id: &'a str,
    pub user_id: &'a str,
    pub status: &'a str,
    pub algorithm: &'a str,
    pub public_key_b64: &'a str,
    pub public_key_mlkem768_b64: Option<&'a str>,
    pub public_key_ed25519_b64: Option<&'a str>,
}

impl<'a> From<&'a DeviceKeyDto> for DirectoryDeviceView<'a> {
    fn from(d: &'a DeviceKeyDto) -> Self {
        Self {
            device_id: &d.device_id,
            user_id: &d.user_id,
            status: &d.status,
            algorithm: &d.algorithm,
            public_key_b64: &d.public_key_b64,
            public_key_mlkem768_b64: d.public_key_mlkem768_b64.as_deref(),
            public_key_ed25519_b64: d.public_key_ed25519_b64.as_deref(),
        }
    }
}

impl<'a> From<&'a UserDevicePublicKeyDto> for DirectoryDeviceView<'a> {
    fn from(d: &'a UserDevicePublicKeyDto) -> Self {
        Self {
            device_id: &d.device_id,
            user_id: &d.user_id,
            status: &d.status,
            algorithm: &d.algorithm,
            public_key_b64: &d.public_key_b64,
            public_key_mlkem768_b64: d.public_key_mlkem768_b64.as_deref(),
            public_key_ed25519_b64: d.public_key_ed25519_b64.as_deref(),
        }
    }
}

/// Cross-checks server-returned directory devices against a verified signed
/// [`DeviceRosterStatement`] head (ADR-005 §3.1.3 item 5):
/// - Every `"active"` server device MUST appear in `head.entries` with `RosterDeviceStatus::Active`
///   and constant-time identical `(kem_algorithm, public_key_x25519, public_key_mlkem, device_signing_pk)`.
/// - Every `RosterDeviceStatus::Active` entry in `head.entries` MUST be present among the active
///   directory devices (stopping silent omission of a user's active or PQ device).
/// - Any `"revoked"` directory device MUST NOT be `Active` in `head.entries`.
/// - `"pending_approval"` devices (only present in `GET /v1/devices`) are legitimately absent from
///   `head.entries` until approved.
#[allow(clippy::too_many_lines)]
pub fn verify_directory_devices_against_roster(
    user_id: &UserId,
    directory_devices: &[DirectoryDeviceView<'_>],
    head: &DeviceRosterStatement,
) -> Result<(), CliError> {
    if head.user_id != user_id.as_str() {
        return Err(CliError::security_code(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!(
                "roster head user_id `{}` does not match directory query user `{user_id}`",
                head.user_id
            ),
        ));
    }

    let roster_by_id: BTreeMap<&str, &DeviceRosterEntry> = head
        .entries
        .iter()
        .map(|entry| (entry.device_id.as_str(), entry))
        .collect();

    let mut seen_device_ids: BTreeSet<&str> = BTreeSet::new();
    let mut seen_active_ids: BTreeSet<&str> = BTreeSet::new();

    for dev in directory_devices {
        if dev.user_id != user_id.as_str() {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "directory device `{}` belongs to `{}` instead of `{user_id}`",
                    dev.device_id, dev.user_id
                ),
            ));
        }
        if !seen_device_ids.insert(dev.device_id) {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "directory returned duplicate device `{}` for `{user_id}`",
                    dev.device_id
                ),
            ));
        }

        match dev.status {
            "active" => {
                let Some(entry) = roster_by_id.get(dev.device_id) else {
                    return Err(CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        format!(
                            "directory returned unauthorized active device `{}` absent from signed device roster for `{user_id}`",
                            dev.device_id
                        ),
                    ));
                };
                if entry.status != RosterDeviceStatus::Active {
                    return Err(CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        format!(
                            "directory returned revoked device `{}` as active for `{user_id}`",
                            dev.device_id
                        ),
                    ));
                }
                verify_directory_device_keys_match_entry(dev, entry)?;
                seen_active_ids.insert(dev.device_id);
            }
            "revoked" => {
                if let Some(entry) = roster_by_id.get(dev.device_id)
                    && entry.status == RosterDeviceStatus::Active
                {
                    return Err(CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        format!(
                            "directory marked device `{}` as revoked while signed roster still marks it active for `{user_id}`",
                            dev.device_id
                        ),
                    ));
                }
            }
            "pending_approval" => {
                // Pending devices are not yet in the signed roster; if a server reports a device as
                // pending_approval that is ALREADY in the signed roster, fail closed!
                if roster_by_id.contains_key(dev.device_id) {
                    return Err(CliError::security_code(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        format!(
                            "directory marked already-rostered device `{}` as pending_approval for `{user_id}`",
                            dev.device_id
                        ),
                    ));
                }
            }
            other => {
                return Err(CliError::security_code(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!(
                        "directory returned unexpected device status `{other}` for `{}`",
                        dev.device_id
                    ),
                ));
            }
        }
    }

    // Ensure the server did not silently omit any Active device committed in the signed roster.
    for entry in &head.entries {
        if entry.status == RosterDeviceStatus::Active
            && !seen_active_ids.contains(entry.device_id.as_str())
        {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "directory omitted active device `{}` committed in signed device roster for `{user_id}`",
                    entry.device_id
                ),
            ));
        }
    }

    Ok(())
}

fn verify_directory_device_keys_match_entry(
    dev: &DirectoryDeviceView<'_>,
    entry: &DeviceRosterEntry,
) -> Result<(), CliError> {
    if dev.algorithm != entry.kem_algorithm.as_str() {
        return Err(CliError::security_code(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!(
                "directory KEM algorithm `{}` for device `{}` does not match signed roster `{}`",
                dev.algorithm, dev.device_id, entry.kem_algorithm
            ),
        ));
    }

    let x25519_bytes: [u8; X25519_PUBLIC_KEY_LEN] = BASE64_STANDARD
        .decode(dev.public_key_b64.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "directory X25519 public key for device `{}` is malformed",
                    dev.device_id
                ),
            )
        })?;
    if !constant_time_eq_digest(&x25519_bytes, &entry.public_key_x25519) {
        return Err(CliError::security_code(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!(
                "directory X25519 public key substitution detected for device `{}`",
                dev.device_id
            ),
        ));
    }

    let dir_mlkem = match dev.public_key_mlkem768_b64 {
        Some(b64) => BASE64_STANDARD.decode(b64.trim()).map_err(|_| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "directory ML-KEM-768 public key for device `{}` is malformed",
                    dev.device_id
                ),
            )
        })?,
        None => Vec::new(),
    };
    let mlkem_matches = dir_mlkem.len() == entry.public_key_mlkem.len()
        && constant_time_eq_digest(
            &sha256_digest(&dir_mlkem),
            &sha256_digest(&entry.public_key_mlkem),
        );
    if !mlkem_matches {
        return Err(CliError::security_code(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!(
                "directory ML-KEM-768 public key substitution detected for device `{}`",
                dev.device_id
            ),
        ));
    }

    let dpk_b64 = dev.public_key_ed25519_b64.ok_or_else(|| {
        CliError::security_code(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!(
                "directory omitted Ed25519 DPK_d for signed-roster device `{}`",
                dev.device_id
            ),
        )
    })?;
    let dpk_bytes: [u8; ED25519_PUBLIC_KEY_LEN] = BASE64_STANDARD
        .decode(dpk_b64.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "directory Ed25519 DPK_d for device `{}` is malformed",
                    dev.device_id
                ),
            )
        })?;
    if !constant_time_eq_digest(&dpk_bytes, &entry.device_signing_pk) {
        return Err(CliError::security_code(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!(
                "directory Ed25519 DPK_d substitution detected for device `{}`",
                dev.device_id
            ),
        ));
    }

    Ok(())
}

fn pin_key(server_url: &str, user_id: &UserId) -> Result<String, CliError> {
    let normalized = normalize_server_url(server_url);
    if normalized.is_empty() || normalized.contains('|') {
        return Err(CliError::Config(
            "server URL for identity pin store must be non-empty and must not contain `|`"
                .to_owned(),
        ));
    }
    Ok(format!("{normalized}|{}", user_id.as_str()))
}

fn decode_fingerprint_hex_32(raw: &str) -> Result<[u8; 32], CliError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(CliError::InvalidInput(
            "root fingerprint must be a 64-character hex SHA-256 digest".to_owned(),
        ));
    }
    let decoded = hex::decode(trimmed).map_err(|_| {
        CliError::InvalidInput("root fingerprint contains non-hex characters".to_owned())
    })?;
    decoded
        .try_into()
        .map_err(|_| CliError::InvalidInput("root fingerprint must decode to 32 bytes".to_owned()))
}

fn decode_hex_digest_32(raw: &str, code: &'static str, label: &str) -> Result<[u8; 32], CliError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(CliError::security_code(
            code,
            format!("{label} must be a 64-character hex SHA-256 digest"),
        ));
    }
    let decoded = hex::decode(trimmed).map_err(|_| {
        CliError::security_code(code, format!("{label} contains non-hex characters"))
    })?;
    decoded
        .try_into()
        .map_err(|_| CliError::security_code(code, format!("{label} must decode to 32 bytes")))
}

fn map_roster_transition_error(
    prev: &DeviceRosterStatement,
    next: &DeviceRosterStatement,
    err: &CryptoError,
) -> CliError {
    if next.roster_seq <= prev.roster_seq {
        return CliError::security_code(
            ERR_DEVICE_ROSTER_ROLLBACK,
            format!(
                "device roster sequence did not advance: {} -> {} ({err})",
                prev.roster_seq, next.roster_seq
            ),
        );
    }
    let err_msg = err.to_string();
    if err_msg.contains("prev_hash") {
        return CliError::security_code(
            ERR_DEVICE_ROSTER_EQUIVOCATION,
            format!("device roster hash chain mismatch: {err}"),
        );
    }
    CliError::security_code(
        ERR_DEVICE_ROSTER_UNVERIFIED,
        format!("device roster transition rejected: {err}"),
    )
}

fn enforce_and_update_kem_floor(
    floors: &mut BTreeMap<String, String>,
    entry: &DeviceRosterEntry,
) -> Result<(), CliError> {
    let current_alg = entry.kem_algorithm.as_str();
    match floors.get(&entry.device_id).map(String::as_str) {
        Some(DEVICE_KEY_ALGORITHM_X25519_MLKEM768)
            if entry.kem_algorithm == RosterKemAlgorithm::X25519 =>
        {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "PQ KEM floor downgrade rejected for device `{}`: pinned `{DEVICE_KEY_ALGORITHM_X25519_MLKEM768}`, got `{DEVICE_KEY_ALGORITHM_X25519}`",
                    entry.device_id
                ),
            ));
        }
        Some(DEVICE_KEY_ALGORITHM_X25519)
            if entry.kem_algorithm == RosterKemAlgorithm::X25519MlKem768 =>
        {
            floors.insert(
                entry.device_id.clone(),
                DEVICE_KEY_ALGORITHM_X25519_MLKEM768.to_owned(),
            );
        }
        Some(DEVICE_KEY_ALGORITHM_X25519_MLKEM768)
            if entry.kem_algorithm == RosterKemAlgorithm::X25519MlKem768 => {}
        Some(DEVICE_KEY_ALGORITHM_X25519) if entry.kem_algorithm == RosterKemAlgorithm::X25519 => {}
        Some(other) => {
            return Err(CliError::security_code(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "unrecognized pinned KEM floor `{other}` for device `{}` in local IdentityPinStore",
                    entry.device_id
                ),
            ));
        }
        None => {
            floors.insert(entry.device_id.clone(), current_alg.to_owned());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;

    use tempfile::tempdir;
    use veil_crypto::{
        Ed25519SigningKey, HybridClientKeyPair, MemoryLockPolicy, UnsignedDeviceRosterStatement,
        sha256_hex_lower, sign_device_roster_statement,
    };

    use super::*;

    fn make_entry(dev_id: &str, pq: bool) -> DeviceRosterEntry {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let dpk = dsk.verifying_key().unwrap();
        DeviceRosterEntry {
            device_id: dev_id.to_owned(),
            status: RosterDeviceStatus::Active,
            kem_algorithm: if pq {
                RosterKemAlgorithm::X25519MlKem768
            } else {
                RosterKemAlgorithm::X25519
            },
            public_key_x25519: *kp.public_key().x25519.as_bytes(),
            public_key_mlkem: if pq {
                kp.public_key().ml_kem_768.as_bytes().to_vec()
            } else {
                Vec::new()
            },
            device_signing_pk: *dpk.as_bytes(),
            enrolled_at: 1_700_000_000,
            revoked_at: None,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn identity_pin_store_authority_precedence_rollback_equivocation_and_pq_floor() {
        let tmp = tempdir().unwrap();
        let session_store = SessionStore::new(tmp.path().join("cfg"));
        let pin_store = IdentityPinStore::from_session_store(&session_store);
        let server = "http://127.0.0.1:8443/";
        let uid = UserId::new("usr_bob").unwrap();
        let now = Utc::now();

        let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let rpk = rsk.verifying_key().unwrap();
        let entry1 = make_entry("dev_bob_1", true);

        let stmt1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: uid.as_str().to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_700_000_001,
                entries: vec![entry1.clone()],
            },
            &rsk,
        )
        .unwrap();
        let hash1 = veil_crypto::hash_device_roster_statement(&stmt1).unwrap();

        // Pin via WorkspaceAuthority BEFORE first roster fetch (takes precedence over blind TOFU!).
        let auth_pin = pin_store
            .pin_from_workspace_authority(server, &uid, SigningAlgorithm::Ed25519, &rpk, now)
            .unwrap();
        assert_eq!(auth_pin.trust_level, IdentityTrustLevel::WorkspaceAuthority);
        assert_eq!(auth_pin.root_generation, 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(pin_store.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify stmt1 advances pin while preserving WorkspaceAuthority trust level.
        let outcome1 = pin_store
            .verify_and_update_roster_chain(
                server,
                &uid,
                std::slice::from_ref(&stmt1),
                Some(&rpk),
                now,
            )
            .unwrap();
        assert_eq!(outcome1.pin.root_generation, 1);
        assert_eq!(outcome1.pin.last_verified_roster_seq, 1);
        assert_eq!(
            outcome1.pin.trust_level,
            IdentityTrustLevel::WorkspaceAuthority
        );

        // Append stmt2.
        let entry2 = make_entry("dev_bob_2", true);
        let stmt2 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: uid.as_str().to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: hash1,
                issued_at: 1_700_000_010,
                entries: vec![entry1.clone(), entry2],
            },
            &rsk,
        )
        .unwrap();
        let outcome2 = pin_store
            .verify_and_update_roster_chain(
                server,
                &uid,
                std::slice::from_ref(&stmt2),
                Some(&rpk),
                now,
            )
            .unwrap();
        assert_eq!(outcome2.pin.last_verified_roster_seq, 2);

        // Rollback to stmt1 MUST fail closed with DEVICE_ROSTER_ROLLBACK.
        let rb_err = pin_store
            .verify_and_update_roster_chain(
                server,
                &uid,
                std::slice::from_ref(&stmt1),
                Some(&rpk),
                now,
            )
            .unwrap_err();
        assert!(rb_err.has_error_code(ERR_DEVICE_ROSTER_ROLLBACK));

        // Equivocation at seq 2 with different issued_at MUST fail closed with DEVICE_ROSTER_EQUIVOCATION.
        let eq_stmt2 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: uid.as_str().to_owned(),
                root_generation: 1,
                roster_seq: 2,
                prev_hash: hash1,
                issued_at: 1_700_000_999,
                entries: vec![entry1.clone()],
            },
            &rsk,
        )
        .unwrap();
        let eq_err = pin_store
            .verify_and_update_roster_chain(server, &uid, &[eq_stmt2], Some(&rpk), now)
            .unwrap_err();
        assert!(eq_err.has_error_code(ERR_DEVICE_ROSTER_EQUIVOCATION));

        // Anti-stripping: root_identity = None for already-pinned user MUST fail IDENTITY_KEY_MISMATCH.
        let strip_err = pin_store
            .verify_server_roster_response(server, &uid, None, None, &[], None, now)
            .unwrap_err();
        assert!(strip_err.has_error_code(ERR_IDENTITY_KEY_MISMATCH));

        // Break-glass explicit pin to generation 2 preserves existing PQ device_kem_floors!
        let gen2_signing_key = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let gen2_verifying_key = gen2_signing_key.verifying_key().unwrap();
        let fp2 = sha256_hex_lower(gen2_verifying_key.as_bytes());
        let re_pinned = pin_store
            .pin_explicit(
                server,
                &uid,
                2,
                SigningAlgorithm::Ed25519,
                &gen2_verifying_key,
                &fp2,
                now,
            )
            .unwrap();
        assert_eq!(re_pinned.root_generation, 2);
        assert_eq!(re_pinned.trust_level, IdentityTrustLevel::ExplicitVerified);
        assert_eq!(
            re_pinned
                .device_kem_floors
                .get("dev_bob_1")
                .map(String::as_str),
            Some(DEVICE_KEY_ALGORITHM_X25519_MLKEM768)
        );

        // Downgrading dev_bob_1 to classical x25519 in gen 2 MUST be rejected by device_kem_floors!
        let mut downgraded = make_entry("dev_bob_1", false);
        downgraded.device_id = "dev_bob_1".to_owned();
        let stmt_gen2_downgraded = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: uid.as_str().to_owned(),
                root_generation: 2,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_700_001_000,
                entries: vec![downgraded],
            },
            &gen2_signing_key,
        )
        .unwrap();
        let pq_err = pin_store
            .verify_and_update_roster_chain(server, &uid, &[stmt_gen2_downgraded], None, now)
            .unwrap_err();
        assert!(pq_err.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));
        assert!(pq_err.to_string().contains("PQ KEM floor downgrade"));
    }

    #[test]
    fn directory_device_cross_check_detects_key_substitution_and_injection() {
        let uid = UserId::new("usr_carol").unwrap();
        let rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let entry = make_entry("dev_carol_1", true);
        let stmt = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: uid.as_str().to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_700_000_000,
                entries: vec![entry.clone()],
            },
            &rsk,
        )
        .unwrap();

        let good_x = BASE64_STANDARD.encode(entry.public_key_x25519);
        let good_mlkem = BASE64_STANDARD.encode(&entry.public_key_mlkem);
        let good_dpk = BASE64_STANDARD.encode(entry.device_signing_pk);
        let honest = DirectoryDeviceView {
            device_id: "dev_carol_1",
            user_id: "usr_carol",
            status: "active",
            algorithm: DEVICE_KEY_ALGORITHM_X25519_MLKEM768,
            public_key_b64: &good_x,
            public_key_mlkem768_b64: Some(&good_mlkem),
            public_key_ed25519_b64: Some(&good_dpk),
        };
        verify_directory_devices_against_roster(&uid, &[honest], &stmt).unwrap();

        // Key substitution attack
        let mut tampered_x = entry.public_key_x25519;
        tampered_x[0] ^= 0xff;
        let bad_x = BASE64_STANDARD.encode(tampered_x);
        let sub_dev = DirectoryDeviceView {
            public_key_b64: &bad_x,
            ..honest
        };
        let sub_err = verify_directory_devices_against_roster(&uid, &[sub_dev], &stmt).unwrap_err();
        assert!(sub_err.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));

        // Unauthorized device injection
        let injected = DirectoryDeviceView {
            device_id: "dev_evil_injected",
            ..honest
        };
        let inj_err =
            verify_directory_devices_against_roster(&uid, &[honest, injected], &stmt).unwrap_err();
        assert!(inj_err.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));

        // Duplicate "active" device_id row MUST fail closed!
        let dup_err =
            verify_directory_devices_against_roster(&uid, &[honest, honest], &stmt).unwrap_err();
        assert!(dup_err.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));

        // Duplicate "pending_approval", duplicate "revoked", and cross-status duplicate rows
        // MUST all fail closed with ERR_DEVICE_ROSTER_UNVERIFIED!
        let pending_a = DirectoryDeviceView {
            device_id: "dev_carol_pending",
            status: "pending_approval",
            ..honest
        };
        let pending_b = DirectoryDeviceView {
            public_key_b64: &bad_x,
            ..pending_a
        };
        let dup_pending_err =
            verify_directory_devices_against_roster(&uid, &[honest, pending_a, pending_b], &stmt)
                .unwrap_err();
        assert!(dup_pending_err.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));

        let revoked_unrostered = DirectoryDeviceView {
            device_id: "dev_carol_old",
            status: "revoked",
            ..honest
        };
        let dup_revoked_err = verify_directory_devices_against_roster(
            &uid,
            &[honest, revoked_unrostered, revoked_unrostered],
            &stmt,
        )
        .unwrap_err();
        assert!(dup_revoked_err.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));

        let cross_status_pending = DirectoryDeviceView {
            status: "pending_approval",
            ..revoked_unrostered
        };
        let cross_dup_err = verify_directory_devices_against_roster(
            &uid,
            &[honest, revoked_unrostered, cross_status_pending],
            &stmt,
        )
        .unwrap_err();
        assert!(cross_dup_err.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn verify_server_roster_response_enforces_root_summary_cross_checks_without_poisoning() {
        let server = "http://127.0.0.1:8443/";
        let uid = UserId::new("usr_dave").unwrap();
        let now = Utc::now();

        let victim_signing_key = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let victim_verifying_key = victim_signing_key.verifying_key().unwrap();
        let attacker_signing_key =
            Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let attacker_verifying_key = attacker_signing_key.verifying_key().unwrap();

        let entry1 = make_entry("dev_dave_1", true);
        let stmt1 = sign_device_roster_statement(
            UnsignedDeviceRosterStatement {
                user_id: uid.as_str().to_owned(),
                root_generation: 1,
                roster_seq: 1,
                prev_hash: [0u8; 32],
                issued_at: 1_700_000_001,
                entries: vec![entry1.clone()],
            },
            &victim_signing_key,
        )
        .unwrap();
        let hash1 = hash_device_roster_statement(&stmt1).unwrap();
        let stmt1_dto = DeviceRosterStatementDto {
            format_version: stmt1.format_version,
            signature_algorithm: stmt1.signature_algorithm.as_str().to_owned(),
            user_id: stmt1.user_id.clone(),
            root_generation: stmt1.root_generation,
            roster_seq: stmt1.roster_seq,
            prev_hash_hex: hex::encode(stmt1.prev_hash),
            statement_hash_hex: hex::encode(hash1),
            root_pk_b64: BASE64_STANDARD.encode(&stmt1.root_pk),
            issued_at: stmt1.issued_at,
            recorded_at: now,
            entries: vec![crate::client::DeviceRosterEntryDto::from_entry(&entry1)],
            signature_b64: BASE64_STANDARD.encode(stmt1.signature.as_bytes()),
            pq_signature_b64: None,
        };
        let honest_summary = AccountRootIdentitySummaryDto {
            user_id: uid.as_str().to_owned(),
            root_generation: 1,
            signature_algorithm: "ed25519".to_owned(),
            root_public_key_b64: BASE64_STANDARD.encode(victim_verifying_key.as_bytes()),
            pq_signing_pk_b64: None,
            current_roster_seq: 1,
            current_roster_hash_hex: Some(hex::encode(hash1)),
            created_at: now,
            updated_at: now,
        };

        // 1. Empty-delta branch with mismatched root_generation / root_pk MUST fail closed and NOT mutate snapshot.
        let mut snap1 = IdentityPinsSnapshot::default();
        let bad_gen_summary = AccountRootIdentitySummaryDto {
            root_generation: 99,
            root_public_key_b64: BASE64_STANDARD.encode(attacker_verifying_key.as_bytes()),
            ..honest_summary.clone()
        };
        let err_empty_delta = snap1
            .verify_server_roster_response(
                server,
                &uid,
                Some(&bad_gen_summary),
                Some(&stmt1_dto),
                &[],
                None,
                now,
            )
            .unwrap_err();
        assert!(err_empty_delta.has_error_code(ERR_IDENTITY_KEY_MISMATCH));
        assert!(!snap1.is_dirty(), "snapshot must remain clean on rejection");
        assert!(snap1.get_pin(server, &uid).unwrap().is_none());

        // 2. Non-empty branch with mismatched root_summary MUST NOT poison snapshot in memory.
        let mut snap2 = IdentityPinsSnapshot::default();
        let err_non_empty = snap2
            .verify_server_roster_response(
                server,
                &uid,
                Some(&bad_gen_summary),
                Some(&stmt1_dto),
                std::slice::from_ref(&stmt1_dto),
                None,
                now,
            )
            .unwrap_err();
        assert!(err_non_empty.has_error_code(ERR_IDENTITY_KEY_MISMATCH));
        assert!(!snap2.is_dirty(), "snapshot must NOT be poisoned on error");
        assert!(snap2.get_pin(server, &uid).unwrap().is_none());

        // 3. Invalid root_summary.signature_algorithm and unexpected pq_signing_pk_b64 MUST fail closed.
        let mut snap3 = IdentityPinsSnapshot::default();
        let bad_alg_summary = AccountRootIdentitySummaryDto {
            signature_algorithm: "completely-invalid-alg".to_owned(),
            ..honest_summary.clone()
        };
        let err_alg = snap3
            .verify_server_roster_response(
                server,
                &uid,
                Some(&bad_alg_summary),
                Some(&stmt1_dto),
                std::slice::from_ref(&stmt1_dto),
                None,
                now,
            )
            .unwrap_err();
        assert!(err_alg.has_error_code(ERR_IDENTITY_KEY_MISMATCH));
        assert!(!snap3.is_dirty());

        let bad_pq_summary = AccountRootIdentitySummaryDto {
            pq_signing_pk_b64: Some(BASE64_STANDARD.encode([0xAAu8; 32])),
            ..honest_summary.clone()
        };
        let err_pq = snap3
            .verify_server_roster_response(
                server,
                &uid,
                Some(&bad_pq_summary),
                Some(&stmt1_dto),
                std::slice::from_ref(&stmt1_dto),
                None,
                now,
            )
            .unwrap_err();
        assert!(err_pq.has_error_code(ERR_IDENTITY_KEY_MISMATCH));
        assert!(!snap3.is_dirty());

        // 4. Pin honest seq=1, then verify mismatched current_roster_seq / current_roster_hash_hex fail closed.
        let mut snap4 = IdentityPinsSnapshot::default();
        let ok = snap4
            .verify_server_roster_response(
                server,
                &uid,
                Some(&honest_summary),
                Some(&stmt1_dto),
                std::slice::from_ref(&stmt1_dto),
                None,
                now,
            )
            .unwrap()
            .unwrap();
        assert_eq!(ok.pin.last_verified_roster_seq, 1);

        let withheld_seq_summary = AccountRootIdentitySummaryDto {
            current_roster_seq: 5,
            ..honest_summary.clone()
        };
        let err_seq = snap4
            .verify_server_roster_response(
                server,
                &uid,
                Some(&withheld_seq_summary),
                Some(&stmt1_dto),
                &[],
                None,
                now,
            )
            .unwrap_err();
        assert!(err_seq.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));

        let missing_hash_summary = AccountRootIdentitySummaryDto {
            current_roster_hash_hex: None,
            ..honest_summary.clone()
        };
        let err_missing_hash = snap4
            .verify_server_roster_response(
                server,
                &uid,
                Some(&missing_hash_summary),
                Some(&stmt1_dto),
                &[],
                None,
                now,
            )
            .unwrap_err();
        assert!(err_missing_hash.has_error_code(ERR_DEVICE_ROSTER_UNVERIFIED));

        let bad_hash_summary = AccountRootIdentitySummaryDto {
            current_roster_hash_hex: Some("ff".repeat(32)),
            ..honest_summary
        };
        let err_bad_hash = snap4
            .verify_server_roster_response(
                server,
                &uid,
                Some(&bad_hash_summary),
                Some(&stmt1_dto),
                &[],
                None,
                now,
            )
            .unwrap_err();
        assert!(err_bad_hash.has_error_code(ERR_DEVICE_ROSTER_EQUIVOCATION));
    }
}
