//! Owner-only local opaque workspace mount metadata & ADR-005 Story 3 security pins
//! persisted under `<config-dir>/workspaces/<workspace-id>.json`.
//!
//! # Zero-Knowledge Invariant
//! Persists ONLY opaque workspace/resource/blob identifiers, non-secret cryptographic
//! commitment hashes / sequence counters (v2), and an optional wrapped WKEK envelope batch
//! awaiting initial server publication. NEVER stores raw symmetric keys, plaintext workspace
//! display names, or document filenames.
//!
//! # Backward Compatibility (`v1 -> v2`)
//! - `LocalWorkspaceState` retains its exact 6 public fields for downstream callers (including
//!   `veil-desktop` struct literals).
//! - `WorkspaceStateStore::load_optional_v2` seamlessly migrates on-disk `version == 1` records
//!   in memory to `version == 2` with an empty [`WorkspaceSecurityPinV2`], rejecting any other
//!   version (`0`, `>= 3`) or mismatched `workspace_id` fail-closed.
//! - Legacy `WorkspaceStateStore::save` preserves any existing on-disk [`WorkspaceSecurityPinV2`]
//!   so un-upgraded callers NEVER clobber ADR-005 authority or WKEK commitment pins.

use core::fmt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use veil_core::WorkspaceId;

use crate::client::WrappedEnvelopeInputDto;
use crate::envelope_codec::WORKSPACE_MANIFEST_RESOURCE_ID;
use crate::error::{CliError, ERR_WKEK_COMMITMENT_INVALID, ERR_WORKSPACE_AUTHORITY_INVALID};
use crate::session::{
    SessionStore, ensure_secure_dir, read_secure_file_nofollow_bounded, write_secure_file_atomic,
};

/// Subdirectory under `<config-dir>` storing opaque local workspace mount records.
pub const WORKSPACES_SUBDIR: &str = "workspaces";

/// Legacy v1 schema version for local opaque workspace mount records.
pub const WORKSPACE_STATE_VERSION_V1: u16 = 1;

/// ADR-005 Story 3 v2 schema version pinning signed authority & WKEK epoch commitment metadata.
pub const WORKSPACE_STATE_VERSION_V2: u16 = 2;

/// Current schema version for local opaque workspace mount records (`v2`).
pub const WORKSPACE_STATE_VERSION: u16 = WORKSPACE_STATE_VERSION_V2;

/// Hard upper bound on serialized workspace state JSON size read from disk.
const MAX_WORKSPACE_STATE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Opaque local workspace mount state persisted with `0o600` permissions (v1 6-field projection).
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalWorkspaceState {
    /// Schema format version (`WORKSPACE_STATE_VERSION_V1` or `WORKSPACE_STATE_VERSION_V2`).
    pub version: u16,
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Canonical opaque resource identifier for the workspace manifest envelope.
    pub manifest_resource_id: String,
    /// Optional opaque blob identifier for the workspace manifest on blind storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_blob_id: Option<String>,
    /// UTC timestamp when this workspace was locally mounted.
    pub mounted_at: DateTime<Utc>,
    /// Optional batch of X25519/PQ-wrapped WKEK envelopes (across all active enrolled devices)
    /// awaiting server publication once an administrator assigns the creator's workspace role.
    /// Strictly wrapped ciphertext; cleared immediately once published to `veil-server`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_wkek_envelopes: Vec<WrappedEnvelopeInputDto>,
}

impl LocalWorkspaceState {
    /// Upgrades this 6-field view into a [`LocalWorkspaceStateV2`] carrying `security_pin`.
    #[must_use]
    pub fn into_v2(self, security_pin: WorkspaceSecurityPinV2) -> LocalWorkspaceStateV2 {
        LocalWorkspaceStateV2 {
            version: WORKSPACE_STATE_VERSION_V2,
            workspace_id: self.workspace_id,
            manifest_resource_id: self.manifest_resource_id,
            manifest_blob_id: self.manifest_blob_id,
            mounted_at: self.mounted_at,
            pending_wkek_envelopes: self.pending_wkek_envelopes,
            security_pin,
        }
    }
}

impl fmt::Debug for LocalWorkspaceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalWorkspaceState")
            .field("version", &self.version)
            .field("workspace_id", &self.workspace_id)
            .field("manifest_resource_id", &self.manifest_resource_id)
            .field("manifest_blob_id", &self.manifest_blob_id)
            .field("mounted_at", &self.mounted_at)
            .field(
                "pending_wkek_envelopes",
                &format!(
                    "[REDACTED; {} envelope(s)]",
                    self.pending_wkek_envelopes.len()
                ),
            )
            .finish()
    }
}

/// Non-secret ADR-005 Story 3 workspace authority and WKEK epoch commitment pin state
/// persisted inside `WorkspaceStateStore` v2 (`<config-dir>/workspaces/<workspace-id>.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSecurityPinV2 {
    /// 64-char lowercase hex hash of `WorkspaceAuthorityStatement[authority_seq == 1]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_genesis_hash_hex: Option<String>,
    /// Immutable initial committed `wk_version` pinned by `WorkspaceAuthorityStatement[1]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_wk_version: Option<u32>,
    /// Highest verified `WorkspaceAuthorityStatement.authority_seq` observed locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_authority_seq: Option<u64>,
    /// 64-char lowercase hex hash of `WorkspaceAuthorityStatement[last_authority_seq]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_authority_statement_hash_hex: Option<String>,
    /// 64-char lowercase hex hash of `WkekEpochCommitment[genesis_wk_version]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_commitment_hash_hex: Option<String>,
    /// Highest verified `WkekEpochCommitment.wk_version` observed locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_wk_version: Option<u32>,
    /// 64-char lowercase hex hash of `WkekEpochCommitment[highest_wk_version]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wkek_commitment_hash_hex: Option<String>,
    /// `authority_seq` committed by `WkekEpochCommitment[highest_wk_version]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wkek_authority_seq: Option<u64>,
    /// Offline Path B `key_chain` continuity pin: `wkek_key_commitment` (64-hex) at `highest_wk_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wkek_key_commitment_hex: Option<String>,
    /// Offline Path B `key_chain` continuity pin: `prev_commitment_hash` (64-hex) at `highest_wk_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wkek_prev_commitment_hash_hex: Option<String>,
    /// Offline Path B `key_chain` continuity pin: `authority_statement_hash` (64-hex) at `highest_wk_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wkek_authority_statement_hash_hex: Option<String>,
    /// Offline Path B `key_chain` continuity pin: `wrap_posture` (`"mixed_classical"` | `"strict_pq_hybrid"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wkek_wrap_posture: Option<String>,
    /// Offline Path B `key_chain` continuity pin: `payload_cipher_suite` (`"aes-256-gcm"` | `"chacha20-poly1305"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wkek_payload_cipher_suite: Option<String>,
    /// Offline Path B `key_chain` continuity pin: `recipient_devices_hash` (64-hex) at `highest_wk_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_wkek_recipient_devices_hash_hex: Option<String>,
}

impl WorkspaceSecurityPinV2 {
    /// Returns `true` if any signed `WorkspaceAuthorityStatement` pin has been recorded.
    #[must_use]
    pub fn has_authority_pin(&self) -> bool {
        self.authority_genesis_hash_hex.is_some()
            || self.last_authority_seq.is_some_and(|seq| seq >= 1)
    }

    /// Returns `true` if any signed `WkekEpochCommitment` pin has been recorded.
    #[must_use]
    pub fn has_commitment_pin(&self) -> bool {
        self.genesis_commitment_hash_hex.is_some()
            || self.last_wkek_commitment_hash_hex.is_some()
            || self.highest_wk_version.is_some_and(|v| v >= 1)
    }

    /// Returns `true` if either an authority or WKEK commitment pin has been recorded.
    #[must_use]
    pub fn has_any_signed_pin(&self) -> bool {
        self.has_authority_pin() || self.has_commitment_pin()
    }
}

/// Full v2 opaque local workspace mount state + ADR-005 Story 3 security pins persisted at
/// `<config-dir>/workspaces/<workspace-id>.json`.
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalWorkspaceStateV2 {
    /// Schema format version (`WORKSPACE_STATE_VERSION_V2` on save; `1` or `2` on load).
    pub version: u16,
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Canonical opaque resource identifier for the workspace manifest envelope.
    pub manifest_resource_id: String,
    /// Optional opaque blob identifier for the workspace manifest on blind storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_blob_id: Option<String>,
    /// UTC timestamp when this workspace was locally mounted.
    pub mounted_at: DateTime<Utc>,
    /// Optional wrapped WKEK envelope batch awaiting initial server publication.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_wkek_envelopes: Vec<WrappedEnvelopeInputDto>,
    /// Flattened ADR-005 Story 3 workspace authority and WKEK epoch commitment pins.
    #[serde(flatten, default)]
    pub security_pin: WorkspaceSecurityPinV2,
}

impl LocalWorkspaceStateV2 {
    /// Projects this v2 record down to the legacy 6-field [`LocalWorkspaceState`] view.
    #[must_use]
    pub fn to_v1_view(&self) -> LocalWorkspaceState {
        LocalWorkspaceState {
            version: self.version,
            workspace_id: self.workspace_id.clone(),
            manifest_resource_id: self.manifest_resource_id.clone(),
            manifest_blob_id: self.manifest_blob_id.clone(),
            mounted_at: self.mounted_at,
            pending_wkek_envelopes: self.pending_wkek_envelopes.clone(),
        }
    }
}

impl fmt::Debug for LocalWorkspaceStateV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalWorkspaceStateV2")
            .field("version", &self.version)
            .field("workspace_id", &self.workspace_id)
            .field("manifest_resource_id", &self.manifest_resource_id)
            .field("manifest_blob_id", &self.manifest_blob_id)
            .field("mounted_at", &self.mounted_at)
            .field(
                "pending_wkek_envelopes",
                &format!(
                    "[REDACTED; {} envelope(s)]",
                    self.pending_wkek_envelopes.len()
                ),
            )
            .field("security_pin", &self.security_pin)
            .finish()
    }
}

/// Manages local opaque workspace mount records under `<config-dir>/workspaces/`.
#[derive(Debug, Clone)]
pub struct WorkspaceStateStore {
    workspaces_dir: PathBuf,
}

impl WorkspaceStateStore {
    /// Creates a [`WorkspaceStateStore`] anchored beneath `session_store.config_dir()`.
    #[must_use]
    pub fn from_session_store(session_store: &SessionStore) -> Self {
        Self {
            workspaces_dir: session_store.config_dir().join(WORKSPACES_SUBDIR),
        }
    }

    /// Returns the filesystem path for a validated opaque [`WorkspaceId`].
    #[must_use]
    pub fn state_path(&self, workspace_id: &WorkspaceId) -> PathBuf {
        self.workspaces_dir
            .join(format!("{}.json", workspace_id.as_str()))
    }

    /// Returns the workspaces state directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.workspaces_dir
    }

    /// Loads an existing local workspace mount record as v2, migrating `version == 1` files
    /// cleanly in memory (`version = 2`, empty `security_pin`) and rejecting symlinks,
    /// unsupported versions (`0`, `>= 3`), or mismatched `workspace_id` fail-closed.
    pub fn load_optional_v2(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<LocalWorkspaceStateV2>, CliError> {
        let path = self.state_path(workspace_id);
        let Some(raw) = read_secure_file_nofollow_bounded(&path, MAX_WORKSPACE_STATE_FILE_BYTES)?
        else {
            return Ok(None);
        };

        let mut state: LocalWorkspaceStateV2 =
            serde_json::from_slice(raw.as_slice()).map_err(|_| {
                CliError::Serialization("local workspace mount state file is malformed".to_owned())
            })?;
        match state.version {
            WORKSPACE_STATE_VERSION_V1 => {
                state.version = WORKSPACE_STATE_VERSION_V2;
                state.security_pin = WorkspaceSecurityPinV2::default();
            }
            WORKSPACE_STATE_VERSION_V2 => {}
            other => {
                return Err(CliError::Config(format!(
                    "unsupported local workspace state version {other}"
                )));
            }
        }
        if state.workspace_id != workspace_id.as_str() {
            return Err(CliError::Config(format!(
                "local workspace mount state workspace_id mismatch: expected `{}`, got `{}`",
                workspace_id.as_str(),
                state.workspace_id
            )));
        }
        Ok(Some(state))
    }

    /// Atomically persists a full v2 local workspace mount + security pin record with `0o600`
    /// permissions (Unix) / owner-only protected DACL (Windows), enforcing strict monotonicity
    /// and immutable genesis hashes against any previously persisted local pins (ADR-005 M-6).
    pub fn save_v2(
        &self,
        workspace_id: &WorkspaceId,
        state: &LocalWorkspaceStateV2,
    ) -> Result<(), CliError> {
        if state.workspace_id != workspace_id.as_str() {
            return Err(CliError::Config(format!(
                "refusing to persist workspace state for `{}` under mismatched id `{}`",
                state.workspace_id,
                workspace_id.as_str()
            )));
        }
        let mut normalized = state.clone();
        normalized.version = WORKSPACE_STATE_VERSION_V2;

        if let Some(existing) = self.load_optional_v2(workspace_id)? {
            enforce_monotonic_security_pin_merge(
                workspace_id,
                &existing.security_pin,
                &mut normalized.security_pin,
            )?;
        }

        ensure_secure_dir(&self.workspaces_dir)?;
        let bytes = serde_json::to_vec_pretty(&normalized).map_err(|_| {
            CliError::Serialization("failed to encode local workspace mount state".to_owned())
        })?;
        write_secure_file_atomic(&self.state_path(workspace_id), &bytes)
    }

    /// Persists a legacy 6-field `LocalWorkspaceState` atomically as v2 while **preserving** any
    /// existing on-disk [`WorkspaceSecurityPinV2`] so un-upgraded callers never clobber ADR-005
    /// authority or WKEK commitment pins.
    pub fn save(
        &self,
        workspace_id: &WorkspaceId,
        state: &LocalWorkspaceState,
    ) -> Result<(), CliError> {
        let existing_pin = self
            .load_optional_v2(workspace_id)?
            .map(|existing| existing.security_pin)
            .unwrap_or_default();
        let v2 = state.clone().into_v2(existing_pin);
        self.save_v2(workspace_id, &v2)
    }

    /// Loads an existing local workspace mount record (v1 or v2) projected to the 6-field
    /// [`LocalWorkspaceState`] view.
    pub fn load_optional(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<LocalWorkspaceState>, CliError> {
        Ok(self
            .load_optional_v2(workspace_id)?
            .map(|v2| v2.to_v1_view()))
    }

    /// Loads (or initializes) a v2 workspace state record, applies `update` to its
    /// [`WorkspaceSecurityPinV2`], optionally refreshes `manifest_blob_id`, and persists atomically.
    pub fn update_security_pin<F>(
        &self,
        workspace_id: &WorkspaceId,
        manifest_blob_id: Option<&str>,
        now: DateTime<Utc>,
        update: F,
    ) -> Result<LocalWorkspaceStateV2, CliError>
    where
        F: FnOnce(&mut WorkspaceSecurityPinV2) -> Result<(), CliError>,
    {
        let mut record = match self.load_optional_v2(workspace_id)? {
            Some(existing) => existing,
            None => LocalWorkspaceStateV2 {
                version: WORKSPACE_STATE_VERSION_V2,
                workspace_id: workspace_id.as_str().to_owned(),
                manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
                manifest_blob_id: None,
                mounted_at: now,
                pending_wkek_envelopes: Vec::new(),
                security_pin: WorkspaceSecurityPinV2::default(),
            },
        };
        if let Some(blob_id) = manifest_blob_id {
            record.manifest_blob_id = Some(blob_id.to_owned());
        }
        update(&mut record.security_pin)?;
        self.save_v2(workspace_id, &record)?;
        Ok(record)
    }
}

/// Validates and monotonically merges `next` against an already-persisted `existing` security pin
/// (ADR-005 M-6):
/// - Immutable genesis anchors (`authority_genesis_hash_hex`, `genesis_wk_version`,
///   `genesis_commitment_hash_hex`) cannot be stripped or overwritten with conflicting values.
/// - `last_authority_seq` and `highest_wk_version` can never regress; equal sequences/versions
///   must carry matching hashes (fail closed on equivocation).
/// - If a concurrent writer already persisted a strictly newer `last_authority_seq` or
///   `highest_wk_version`, fail closed rather than regressing the on-disk pin.
#[allow(clippy::too_many_lines)]
pub(crate) fn enforce_monotonic_security_pin_merge(
    workspace_id: &WorkspaceId,
    existing: &WorkspaceSecurityPinV2,
    next: &mut WorkspaceSecurityPinV2,
) -> Result<(), CliError> {
    if let Some(ref old_gen) = existing.authority_genesis_hash_hex {
        match next.authority_genesis_hash_hex {
            None => next.authority_genesis_hash_hex = Some(old_gen.clone()),
            Some(ref new_gen) if new_gen != old_gen => {
                return Err(CliError::security_code(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    format!(
                        "refusing to overwrite pinned authority_genesis_hash for workspace `{workspace_id}`"
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    if let Some(old_gen_wk) = existing.genesis_wk_version {
        match next.genesis_wk_version {
            None => next.genesis_wk_version = Some(old_gen_wk),
            Some(new_gen_wk) if new_gen_wk != old_gen_wk => {
                return Err(CliError::security_code(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    format!(
                        "refusing to overwrite pinned genesis_wk_version ({old_gen_wk} -> {new_gen_wk}) for workspace `{workspace_id}`"
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    if let Some(old_seq) = existing.last_authority_seq {
        match next.last_authority_seq {
            None => {
                next.last_authority_seq = Some(old_seq);
                if next.last_authority_statement_hash_hex.is_none() {
                    next.last_authority_statement_hash_hex
                        .clone_from(&existing.last_authority_statement_hash_hex);
                }
            }
            Some(new_seq) if new_seq < old_seq => {
                return Err(CliError::security_code(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    format!(
                        "refusing to regress pinned last_authority_seq ({old_seq} -> {new_seq}) for workspace `{workspace_id}`"
                    ),
                ));
            }
            Some(new_seq) if new_seq == old_seq => {
                if let (Some(old_h), Some(new_h)) = (
                    existing.last_authority_statement_hash_hex.as_ref(),
                    next.last_authority_statement_hash_hex.as_ref(),
                ) && old_h != new_h
                {
                    return Err(CliError::security_code(
                        ERR_WORKSPACE_AUTHORITY_INVALID,
                        format!(
                            "refusing to overwrite pinned authority hash at seq {old_seq} for workspace `{workspace_id}`"
                        ),
                    ));
                }
                if next.last_authority_statement_hash_hex.is_none() {
                    next.last_authority_statement_hash_hex
                        .clone_from(&existing.last_authority_statement_hash_hex);
                }
            }
            Some(_) => {}
        }
    }

    if let Some(ref old_gen_comm) = existing.genesis_commitment_hash_hex {
        match next.genesis_commitment_hash_hex {
            None => next.genesis_commitment_hash_hex = Some(old_gen_comm.clone()),
            Some(ref new_gen_comm) if new_gen_comm != old_gen_comm => {
                return Err(CliError::security_code(
                    ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "refusing to overwrite pinned genesis_commitment_hash for workspace `{workspace_id}`"
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    if let Some(old_wk) = existing.highest_wk_version {
        match next.highest_wk_version {
            None => {
                next.highest_wk_version = Some(old_wk);
                if next.last_wkek_commitment_hash_hex.is_none() {
                    next.last_wkek_commitment_hash_hex
                        .clone_from(&existing.last_wkek_commitment_hash_hex);
                }
                if next.last_wkek_authority_seq.is_none() {
                    next.last_wkek_authority_seq = existing.last_wkek_authority_seq;
                }
                if next.last_wkek_key_commitment_hex.is_none() {
                    next.last_wkek_key_commitment_hex
                        .clone_from(&existing.last_wkek_key_commitment_hex);
                }
                if next.last_wkek_prev_commitment_hash_hex.is_none() {
                    next.last_wkek_prev_commitment_hash_hex
                        .clone_from(&existing.last_wkek_prev_commitment_hash_hex);
                }
                if next.last_wkek_authority_statement_hash_hex.is_none() {
                    next.last_wkek_authority_statement_hash_hex
                        .clone_from(&existing.last_wkek_authority_statement_hash_hex);
                }
                if next.last_wkek_wrap_posture.is_none() {
                    next.last_wkek_wrap_posture
                        .clone_from(&existing.last_wkek_wrap_posture);
                }
                if next.last_wkek_payload_cipher_suite.is_none() {
                    next.last_wkek_payload_cipher_suite
                        .clone_from(&existing.last_wkek_payload_cipher_suite);
                }
                if next.last_wkek_recipient_devices_hash_hex.is_none() {
                    next.last_wkek_recipient_devices_hash_hex
                        .clone_from(&existing.last_wkek_recipient_devices_hash_hex);
                }
            }
            Some(new_wk) if new_wk < old_wk => {
                return Err(CliError::security_code(
                    ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "refusing to regress pinned highest_wk_version (v{old_wk} -> v{new_wk}) for workspace `{workspace_id}`"
                    ),
                ));
            }
            Some(new_wk) if new_wk == old_wk => {
                if let (Some(old_h), Some(new_h)) = (
                    existing.last_wkek_commitment_hash_hex.as_ref(),
                    next.last_wkek_commitment_hash_hex.as_ref(),
                ) && old_h != new_h
                {
                    return Err(CliError::security_code(
                        ERR_WKEK_COMMITMENT_INVALID,
                        format!(
                            "refusing to overwrite pinned WKEK commitment hash at v{old_wk} for workspace `{workspace_id}`"
                        ),
                    ));
                }
                if next.last_wkek_commitment_hash_hex.is_none() {
                    next.last_wkek_commitment_hash_hex
                        .clone_from(&existing.last_wkek_commitment_hash_hex);
                }
            }
            Some(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn workspace_state_migrates_v1_to_v2_and_preserves_pins_across_legacy_save() {
        let tmp = tempdir().unwrap();
        let session_store = SessionStore::new(tmp.path().join("cfg"));
        let ws_store = WorkspaceStateStore::from_session_store(&session_store);
        let ws_id = WorkspaceId::new("ws_11111111-2222-4333-8444-555555555555").unwrap();

        // Write a genuine pre-ADR-005 v1 JSON file on disk.
        ensure_secure_dir(ws_store.dir()).unwrap();
        let v1_json = serde_json::json!({
            "version": 1,
            "workspace_id": ws_id.as_str(),
            "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "manifest_blob_id": "blob_v1_initial",
            "mounted_at": "2026-01-01T00:00:00Z"
        });
        write_secure_file_atomic(
            &ws_store.state_path(&ws_id),
            serde_json::to_vec_pretty(&v1_json).unwrap().as_slice(),
        )
        .unwrap();

        // v1 loads cleanly into v2 with version upgraded to 2 and empty pins.
        let loaded_v2 = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
        assert_eq!(loaded_v2.version, WORKSPACE_STATE_VERSION_V2);
        assert_eq!(
            loaded_v2.manifest_blob_id.as_deref(),
            Some("blob_v1_initial")
        );
        assert!(!loaded_v2.security_pin.has_any_signed_pin());

        // Persist ADR-005 v2 security pins.
        let now = Utc::now();
        ws_store
            .update_security_pin(&ws_id, Some("blob_v2_manifest"), now, |pin| {
                pin.authority_genesis_hash_hex = Some("aa".repeat(32));
                pin.genesis_wk_version = Some(1);
                pin.last_authority_seq = Some(3);
                pin.last_authority_statement_hash_hex = Some("bb".repeat(32));
                pin.genesis_commitment_hash_hex = Some("cc".repeat(32));
                pin.highest_wk_version = Some(2);
                pin.last_wkek_commitment_hash_hex = Some("dd".repeat(32));
                pin.last_wkek_authority_seq = Some(2);
                Ok(())
            })
            .unwrap();

        // Legacy 6-field save MUST preserve existing v2 pins!
        let legacy = LocalWorkspaceState {
            version: WORKSPACE_STATE_VERSION_V1,
            workspace_id: ws_id.as_str().to_owned(),
            manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            manifest_blob_id: Some("blob_v2_legacy_touch".to_owned()),
            mounted_at: now,
            pending_wkek_envelopes: Vec::new(),
        };
        ws_store.save(&ws_id, &legacy).unwrap();

        let reloaded = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
        assert_eq!(reloaded.version, WORKSPACE_STATE_VERSION_V2);
        assert_eq!(
            reloaded.manifest_blob_id.as_deref(),
            Some("blob_v2_legacy_touch")
        );
        assert_eq!(reloaded.security_pin.last_authority_seq, Some(3));
        assert_eq!(reloaded.security_pin.highest_wk_version, Some(2));
        assert_eq!(
            reloaded.security_pin.last_wkek_commitment_hash_hex,
            Some("dd".repeat(32))
        );

        // Legacy load_optional still projects cleanly.
        let v1_view = ws_store.load_optional(&ws_id).unwrap().unwrap();
        assert_eq!(
            v1_view.manifest_blob_id.as_deref(),
            Some("blob_v2_legacy_touch")
        );
    }

    #[test]
    fn workspace_state_rejects_unsupported_version_mismatched_id_and_symlinks() {
        let tmp = tempdir().unwrap();
        let session_store = SessionStore::new(tmp.path().join("cfg"));
        let ws_store = WorkspaceStateStore::from_session_store(&session_store);
        let ws_id = WorkspaceId::new("ws_11111111-2222-4333-8444-555555555555").unwrap();
        ensure_secure_dir(ws_store.dir()).unwrap();

        // Unsupported version 3
        let bad_ver = serde_json::json!({
            "version": 3,
            "workspace_id": ws_id.as_str(),
            "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "mounted_at": "2026-01-01T00:00:00Z"
        });
        write_secure_file_atomic(
            &ws_store.state_path(&ws_id),
            serde_json::to_vec(&bad_ver).unwrap().as_slice(),
        )
        .unwrap();
        assert!(matches!(
            ws_store.load_optional_v2(&ws_id),
            Err(CliError::Config(_))
        ));

        // Mismatched workspace_id inside JSON
        let bad_id = serde_json::json!({
            "version": 2,
            "workspace_id": "ws_aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "mounted_at": "2026-01-01T00:00:00Z"
        });
        write_secure_file_atomic(
            &ws_store.state_path(&ws_id),
            serde_json::to_vec(&bad_id).unwrap().as_slice(),
        )
        .unwrap();
        assert!(matches!(
            ws_store.load_optional_v2(&ws_id),
            Err(CliError::Config(_))
        ));

        // Symlink refusal
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let ws_sym = WorkspaceId::new("ws_22222222-2222-4333-8444-555555555555").unwrap();
            let target = tmp.path().join("target.json");
            fs::write(&target, b"{}").unwrap();
            symlink(&target, ws_store.state_path(&ws_sym)).unwrap();
            assert!(matches!(
                ws_store.load_optional_v2(&ws_sym),
                Err(CliError::Config(_))
            ));
        }
    }
}
