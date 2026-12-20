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
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use veil_core::{WorkspaceId, is_workspace_manifest_resource_id};
use veil_crypto::constant_time_eq_digest;

use crate::client::WrappedEnvelopeInputDto;
use crate::envelope_codec::WORKSPACE_MANIFEST_RESOURCE_ID;
use crate::error::{
    CliError, ERR_BLOB_ROLLBACK_DETECTED, ERR_MANIFEST_ROLLBACK_DETECTED,
    ERR_WKEK_COMMITMENT_INVALID, ERR_WORKSPACE_AUTHORITY_INVALID,
};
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

/// Hard upper bound on serialized workspace state JSON size read from / written to disk.
const MAX_WORKSPACE_STATE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound on `resource_commitment_pins` map entries persisted per workspace so
/// unbounded document growth can never exceed `MAX_WORKSPACE_STATE_FILE_BYTES`.
pub const MAX_RESOURCE_COMMITMENT_PINS: usize = 4_096;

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

/// Non-secret monotonic ADR-005 §3.5.3 per-resource blob freshness commitment pin stored in
/// [`WorkspaceSecurityPinV2::resource_commitment_pins`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceCommitmentPinV2 {
    /// Highest verified monotonic resource revision (`>= 1`).
    pub highest_revision: u64,
    /// Lowercase 64-char hex SHA-256 of the verified wire ciphertext at `highest_revision`.
    pub last_blob_sha256_hex: String,
    /// Highest verified `BlobFreshnessCommitment.authority_seq` (`Some(>= 1)` once committed;
    /// `None` ONLY for pre-ADR-005 legacy uncommitted manifests tracking `manifest.revision`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_commitment_authority_seq: Option<u64>,
    /// Highest verified resource `current_key_version` (`>= 1`) observed with this pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_key_version: Option<u32>,
}

/// Non-secret ADR-005 Story 3 & Story 4 workspace authority, WKEK epoch commitment, and
/// per-resource blob freshness commitment pin state persisted inside `WorkspaceStateStore` v2
/// (`<config-dir>/workspaces/<workspace-id>.json`).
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
    /// Monotonic per-resource ADR-005 §3.5.3 blob freshness commitment pins keyed by `resource_id`
    /// (covers both documents and `res_workspace_manifest`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resource_commitment_pins: BTreeMap<String, ResourceCommitmentPinV2>,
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

    /// Returns `true` if any resource has a signed `BlobFreshnessCommitment` pin
    /// (`last_commitment_authority_seq.is_some()`). Uncommitted legacy manifest revision pins
    /// (`last_commitment_authority_seq == None`) intentionally return `false`.
    #[must_use]
    pub fn has_committed_resource_pin(&self) -> bool {
        self.resource_commitment_pins
            .values()
            .any(|p| p.last_commitment_authority_seq.is_some())
    }

    /// Returns `true` if any signed authority, WKEK commitment, or committed blob freshness pin
    /// has been recorded (NEVER triggered by uncommitted pre-ADR-005 legacy manifest pins).
    #[must_use]
    pub fn has_any_signed_pin(&self) -> bool {
        self.has_authority_pin() || self.has_commitment_pin() || self.has_committed_resource_pin()
    }

    /// Returns the recorded [`ResourceCommitmentPinV2`] for `resource_id`, if any.
    #[must_use]
    pub fn resource_commitment_pin(&self, resource_id: &str) -> Option<&ResourceCommitmentPinV2> {
        self.resource_commitment_pins.get(resource_id)
    }

    /// Returns the recorded [`ResourceCommitmentPinV2`] for `res_workspace_manifest`, if any.
    #[must_use]
    pub fn manifest_commitment_pin(&self) -> Option<&ResourceCommitmentPinV2> {
        self.resource_commitment_pins
            .get(WORKSPACE_MANIFEST_RESOURCE_ID)
    }

    /// Returns the highest locally observed `WorkspaceManifest.revision`, if any.
    #[must_use]
    pub fn highest_manifest_revision(&self) -> Option<u64> {
        self.manifest_commitment_pin().map(|p| p.highest_revision)
    }

    /// Validates and monotonically records a [`ResourceCommitmentPinV2`] for `resource_id`.
    ///
    /// Rejects malformed pins, revision regressions, `authority_seq` regressions, committed-to-
    /// uncommitted stripping, and same-revision ciphertext hash equivocation fail-closed.
    pub fn record_resource_commitment_pin(
        &mut self,
        resource_id: &str,
        pin: ResourceCommitmentPinV2,
    ) -> Result<(), CliError> {
        validate_resource_commitment_pin(resource_id, &pin)?;
        if let Some(existing) = self.resource_commitment_pins.get(resource_id) {
            let merged = merge_single_resource_commitment_pin(resource_id, existing, &pin, false)?;
            self.resource_commitment_pins
                .insert(resource_id.to_owned(), merged);
        } else {
            self.resource_commitment_pins
                .insert(resource_id.to_owned(), pin);
        }
        Ok(())
    }

    /// Validates and monotonically records an opened `WorkspaceManifest` revision and ciphertext
    /// SHA-256 pin (enforced ALWAYS even on pre-ADR-005 uncommitted legacy manifests).
    pub fn record_opened_manifest_pin(
        &mut self,
        revision: u64,
        blob_sha256_hex: &str,
        commitment_authority_seq: Option<u64>,
        key_version: Option<u32>,
    ) -> Result<(), CliError> {
        let pin = ResourceCommitmentPinV2 {
            highest_revision: revision,
            last_blob_sha256_hex: blob_sha256_hex.to_owned(),
            last_commitment_authority_seq: commitment_authority_seq,
            last_key_version: key_version,
        };
        self.record_resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID, pin)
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
        validate_all_resource_commitment_pins(&state.security_pin.resource_commitment_pins)?;
        Ok(Some(state))
    }

    fn lock_path(&self, workspace_id: &WorkspaceId) -> PathBuf {
        self.workspaces_dir
            .join(format!("{}.json.lock", workspace_id.as_str()))
    }

    fn acquire_lock(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<WorkspaceStateLockGuard, CliError> {
        ensure_secure_dir(&self.workspaces_dir)?;
        let lock_path = self.lock_path(workspace_id);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = opts.open(&lock_path).map_err(|err| {
            CliError::Config(format!(
                "failed to open workspace state lockfile for `{}`: {err}",
                workspace_id.as_str()
            ))
        })?;
        let meta = file.metadata().map_err(|err| {
            CliError::Config(format!(
                "failed to inspect workspace state lockfile metadata for `{}`: {err}",
                workspace_id.as_str()
            ))
        })?;
        if !meta.file_type().is_file() {
            return Err(CliError::Config(format!(
                "workspace state lockfile for `{}` is not a regular file",
                workspace_id.as_str()
            )));
        }
        #[allow(clippy::incompatible_msrv)]
        file.lock().map_err(|err| {
            CliError::Config(format!(
                "failed to acquire exclusive workspace state lock for `{}`: {err}",
                workspace_id.as_str()
            ))
        })?;
        Ok(WorkspaceStateLockGuard { file })
    }

    fn save_v2_under_lock(
        &self,
        workspace_id: &WorkspaceId,
        state: &LocalWorkspaceStateV2,
        existing_on_disk: Option<&LocalWorkspaceStateV2>,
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
        validate_all_resource_commitment_pins(&normalized.security_pin.resource_commitment_pins)?;

        if let Some(existing) = existing_on_disk {
            enforce_monotonic_security_pin_merge(
                workspace_id,
                &existing.security_pin,
                &mut normalized.security_pin,
            )?;
        }

        enforce_resource_commitment_pins_cap(&mut normalized.security_pin.resource_commitment_pins);

        ensure_secure_dir(&self.workspaces_dir)?;
        let bytes = encode_workspace_state_bounded(&mut normalized)?;
        write_secure_file_atomic(&self.state_path(workspace_id), &bytes)
    }

    /// Atomically persists a full v2 local workspace mount + security pin record with `0o600`
    /// permissions (Unix) / owner-only protected DACL (Windows), enforcing strict monotonicity
    /// and immutable genesis hashes against any previously persisted local pins (ADR-005 M-6).
    pub fn save_v2(
        &self,
        workspace_id: &WorkspaceId,
        state: &LocalWorkspaceStateV2,
    ) -> Result<(), CliError> {
        let _lock = self.acquire_lock(workspace_id)?;
        let existing = self.load_optional_v2(workspace_id)?;
        self.save_v2_under_lock(workspace_id, state, existing.as_ref())
    }

    /// Persists a legacy 6-field `LocalWorkspaceState` atomically as v2 while **preserving** any
    /// existing on-disk [`WorkspaceSecurityPinV2`] so un-upgraded callers never clobber ADR-005
    /// authority or WKEK commitment pins.
    pub fn save(
        &self,
        workspace_id: &WorkspaceId,
        state: &LocalWorkspaceState,
    ) -> Result<(), CliError> {
        let _lock = self.acquire_lock(workspace_id)?;
        let existing = self.load_optional_v2(workspace_id)?;
        let existing_pin = existing
            .as_ref()
            .map(|e| e.security_pin.clone())
            .unwrap_or_default();
        let v2 = state.clone().into_v2(existing_pin);
        self.save_v2_under_lock(workspace_id, &v2, existing.as_ref())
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

    /// Loads (or initializes) a v2 workspace state record under an exclusive OS lockfile,
    /// applies `update` to its [`WorkspaceSecurityPinV2`], optionally refreshes `manifest_blob_id`,
    /// and persists atomically without a racy double reload.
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
        let _lock = self.acquire_lock(workspace_id)?;
        let existing = self.load_optional_v2(workspace_id)?;
        let mut record = match existing.as_ref() {
            Some(ex) => ex.clone(),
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
        self.save_v2_under_lock(workspace_id, &record, existing.as_ref())?;
        Ok(record)
    }
}

struct WorkspaceStateLockGuard {
    file: File,
}

impl Drop for WorkspaceStateLockGuard {
    fn drop(&mut self) {
        #[allow(clippy::incompatible_msrv)]
        let _ = self.file.unlock();
    }
}

/// Bounds `resource_commitment_pins` to [`MAX_RESOURCE_COMMITMENT_PINS`] entries by evicting
/// lowest-priority non-manifest entries first, NEVER evicting `res_workspace_manifest`.
fn enforce_resource_commitment_pins_cap(pins: &mut BTreeMap<String, ResourceCommitmentPinV2>) {
    if pins.len() <= MAX_RESOURCE_COMMITMENT_PINS {
        return;
    }
    let excess = pins.len().saturating_sub(MAX_RESOURCE_COMMITMENT_PINS);
    let mut evictable: Vec<(u64, u64, String)> = pins
        .iter()
        .filter(|(res_id, _)| !is_workspace_manifest_resource_id(res_id))
        .map(|(res_id, pin)| {
            (
                pin.last_commitment_authority_seq.unwrap_or(0),
                pin.highest_revision,
                res_id.clone(),
            )
        })
        .collect();
    evictable.sort();
    for (_, _, res_id) in evictable.into_iter().take(excess) {
        pins.remove(&res_id);
    }
}

/// Encodes `LocalWorkspaceStateV2` to JSON and guarantees the output never exceeds
/// [`MAX_WORKSPACE_STATE_FILE_BYTES`] (evicting non-manifest resource pins first, NEVER evicting
/// `res_workspace_manifest`, and failing closed if still oversized).
fn encode_workspace_state_bounded(state: &mut LocalWorkspaceStateV2) -> Result<Vec<u8>, CliError> {
    loop {
        let bytes = serde_json::to_vec_pretty(state).map_err(|_| {
            CliError::Serialization("failed to encode local workspace mount state".to_owned())
        })?;
        if bytes.len() <= MAX_WORKSPACE_STATE_FILE_BYTES {
            return Ok(bytes);
        }
        let non_manifest_count = state
            .security_pin
            .resource_commitment_pins
            .keys()
            .filter(|res_id| !is_workspace_manifest_resource_id(res_id))
            .count();
        if non_manifest_count == 0 {
            return Err(CliError::Config(format!(
                "local workspace state exceeds maximum allowed size ({} > {} bytes)",
                bytes.len(),
                MAX_WORKSPACE_STATE_FILE_BYTES
            )));
        }
        // Evict half (at least 1) of remaining lowest-priority non-manifest resource pins.
        let to_evict = (non_manifest_count / 2).max(1);
        let mut evictable: Vec<(u64, u64, String)> = state
            .security_pin
            .resource_commitment_pins
            .iter()
            .filter(|(res_id, _)| !is_workspace_manifest_resource_id(res_id))
            .map(|(res_id, pin)| {
                (
                    pin.last_commitment_authority_seq.unwrap_or(0),
                    pin.highest_revision,
                    res_id.clone(),
                )
            })
            .collect();
        evictable.sort();
        for (_, _, res_id) in evictable.into_iter().take(to_evict) {
            state.security_pin.resource_commitment_pins.remove(&res_id);
        }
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

    validate_all_resource_commitment_pins(&next.resource_commitment_pins)?;
    for (res_id, old_pin) in &existing.resource_commitment_pins {
        if let Some(new_pin) = next.resource_commitment_pins.get(res_id) {
            let merged = merge_single_resource_commitment_pin(res_id, old_pin, new_pin, false)?;
            next.resource_commitment_pins.insert(res_id.clone(), merged);
        } else {
            // Preserve sibling resource pins that were absent from a partial/legacy snapshot.
            next.resource_commitment_pins
                .insert(res_id.clone(), old_pin.clone());
        }
    }

    Ok(())
}

/// Validates every entry in a `resource_commitment_pins` map.
pub(crate) fn validate_all_resource_commitment_pins(
    pins: &BTreeMap<String, ResourceCommitmentPinV2>,
) -> Result<(), CliError> {
    for (res_id, pin) in pins {
        validate_resource_commitment_pin(res_id, pin)?;
    }
    Ok(())
}

/// Validates a single [`ResourceCommitmentPinV2`] entry.
pub(crate) fn validate_resource_commitment_pin(
    resource_id: &str,
    pin: &ResourceCommitmentPinV2,
) -> Result<(), CliError> {
    if resource_id.is_empty() {
        return Err(CliError::Config(
            "resource_commitment_pins contains empty resource_id key".to_owned(),
        ));
    }
    if pin.highest_revision == 0 {
        return Err(CliError::Config(format!(
            "resource commitment pin for `{resource_id}` has invalid highest_revision 0"
        )));
    }
    let _ = decode_pin_sha256_32(&pin.last_blob_sha256_hex).map_err(|msg| {
        CliError::Config(format!(
            "resource commitment pin for `{resource_id}` has invalid last_blob_sha256_hex: {msg}"
        ))
    })?;
    if pin.last_commitment_authority_seq == Some(0) {
        return Err(CliError::Config(format!(
            "resource commitment pin for `{resource_id}` has invalid last_commitment_authority_seq 0"
        )));
    }
    if pin.last_key_version == Some(0) {
        return Err(CliError::Config(format!(
            "resource commitment pin for `{resource_id}` has invalid last_key_version 0"
        )));
    }
    Ok(())
}

/// Merges a single [`ResourceCommitmentPinV2`] monotonically.
///
/// When `clamp_stale_revision` is `false` (used by `save_v2` and direct `record_*` calls),
/// any revision or `authority_seq` regression fails closed with `BLOB_ROLLBACK_DETECTED` /
/// `MANIFEST_ROLLBACK_DETECTED`. When `clamp_stale_revision` is `true` (used by concurrent
/// reader pin-persistence helpers), a strictly higher on-disk revision is preserved without
/// failing while same-revision equivocation and committed-to-uncommitted stripping still fail
/// closed.
pub(crate) fn merge_single_resource_commitment_pin(
    resource_id: &str,
    existing: &ResourceCommitmentPinV2,
    next: &ResourceCommitmentPinV2,
    clamp_stale_revision: bool,
) -> Result<ResourceCommitmentPinV2, CliError> {
    validate_resource_commitment_pin(resource_id, existing)?;
    validate_resource_commitment_pin(resource_id, next)?;
    let rollback_code = if is_workspace_manifest_resource_id(resource_id) {
        ERR_MANIFEST_ROLLBACK_DETECTED
    } else {
        ERR_BLOB_ROLLBACK_DETECTED
    };

    if next.highest_revision < existing.highest_revision {
        if clamp_stale_revision {
            return Ok(existing.clone());
        }
        return Err(CliError::security_code(
            rollback_code,
            format!(
                "refusing to regress pinned highest_revision ({} -> {}) for resource `{resource_id}`",
                existing.highest_revision, next.highest_revision
            ),
        ));
    }

    if next.highest_revision == existing.highest_revision {
        let old_sha = decode_pin_sha256_32(&existing.last_blob_sha256_hex)
            .map_err(|msg| CliError::security_code(rollback_code, msg))?;
        let new_sha = decode_pin_sha256_32(&next.last_blob_sha256_hex)
            .map_err(|msg| CliError::security_code(rollback_code, msg))?;
        if !constant_time_eq_digest(&old_sha, &new_sha) {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "same-revision equivocation detected at revision {} for resource `{resource_id}`",
                    existing.highest_revision
                ),
            ));
        }
    }

    let merged_auth_seq = match (
        existing.last_commitment_authority_seq,
        next.last_commitment_authority_seq,
    ) {
        (Some(old_auth), None) => {
            return Err(CliError::security_code(
                rollback_code,
                format!(
                    "refusing to strip committed last_commitment_authority_seq ({old_auth} -> None) for resource `{resource_id}`"
                ),
            ));
        }
        (Some(old_auth), Some(new_auth)) if new_auth < old_auth => {
            if clamp_stale_revision && next.highest_revision == existing.highest_revision {
                Some(old_auth)
            } else {
                return Err(CliError::security_code(
                    rollback_code,
                    format!(
                        "refusing to regress pinned last_commitment_authority_seq ({old_auth} -> {new_auth}) for resource `{resource_id}`"
                    ),
                ));
            }
        }
        (_, new_auth) => new_auth,
    };

    let merged_key_version = match (existing.last_key_version, next.last_key_version) {
        (Some(old_kv), None) => Some(old_kv),
        (Some(old_kv), Some(new_kv)) if new_kv < old_kv => {
            if clamp_stale_revision && next.highest_revision == existing.highest_revision {
                Some(old_kv)
            } else {
                return Err(CliError::security_code(
                    rollback_code,
                    format!(
                        "refusing to regress pinned last_key_version ({old_kv} -> {new_kv}) for resource `{resource_id}`"
                    ),
                ));
            }
        }
        (_, new_kv) => new_kv,
    };

    Ok(ResourceCommitmentPinV2 {
        highest_revision: next.highest_revision,
        last_blob_sha256_hex: next.last_blob_sha256_hex.clone(),
        last_commitment_authority_seq: merged_auth_seq,
        last_key_version: merged_key_version,
    })
}

fn decode_pin_sha256_32(raw: &str) -> Result<[u8; 32], &'static str> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("must be 64-character lowercase hex");
    }
    let bytes = hex::decode(raw).map_err(|_| "invalid hexadecimal")?;
    bytes
        .try_into()
        .map_err(|_| "must decode to exactly 32 bytes")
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn resource_commitment_pins_monotonic_merge_sibling_preservation_and_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SessionStore::new(tmp.path().to_path_buf());
        let ws_store = WorkspaceStateStore::from_session_store(&store);
        let ws_id = WorkspaceId::new("ws_33333333-3333-4444-8555-666666666666").unwrap();
        let now = Utc::now();
        let h1 = "11".repeat(32);
        let h2 = "22".repeat(32);
        let h3 = "33".repeat(32);

        // 1. Legacy v2 file without `resource_commitment_pins` deserializes cleanly.
        let legacy_v2_json = serde_json::json!({
            "version": 2,
            "workspace_id": ws_id.as_str(),
            "manifest_resource_id": WORKSPACE_MANIFEST_RESOURCE_ID,
            "mounted_at": now.to_rfc3339(),
        });
        ensure_secure_dir(ws_store.dir()).unwrap();
        write_secure_file_atomic(
            &ws_store.state_path(&ws_id),
            serde_json::to_vec(&legacy_v2_json).unwrap().as_slice(),
        )
        .unwrap();
        let loaded = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
        assert!(loaded.security_pin.resource_commitment_pins.is_empty());
        assert!(!loaded.security_pin.has_any_signed_pin());

        // 2. Uncommitted legacy manifest pin does NOT flip `has_any_signed_pin()`.
        ws_store
            .update_security_pin(&ws_id, Some("blob_man_1"), now, |pin| {
                pin.record_opened_manifest_pin(3, &h1, None, Some(1))
            })
            .unwrap();
        let after_legacy_man = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
        assert_eq!(
            after_legacy_man.security_pin.highest_manifest_revision(),
            Some(3)
        );
        assert!(!after_legacy_man.security_pin.has_any_signed_pin());

        // 3. Committed doc pin + manifest pin advance, sibling preservation, and legacy `save()`.
        ws_store
            .update_security_pin(&ws_id, Some("blob_man_2"), now, |pin| {
                pin.record_opened_manifest_pin(4, &h2, Some(2), Some(1))?;
                pin.record_resource_commitment_pin(
                    "res_doc_a",
                    ResourceCommitmentPinV2 {
                        highest_revision: 2,
                        last_blob_sha256_hex: h1.clone(),
                        last_commitment_authority_seq: Some(2),
                        last_key_version: Some(1),
                    },
                )
            })
            .unwrap();
        let after_commit = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
        assert!(after_commit.security_pin.has_any_signed_pin());

        // Partial v2 snapshot omitting `res_doc_a` preserves sibling pin.
        let mut partial = after_commit.clone();
        partial
            .security_pin
            .resource_commitment_pins
            .remove("res_doc_a");
        partial
            .security_pin
            .record_resource_commitment_pin(
                "res_doc_b",
                ResourceCommitmentPinV2 {
                    highest_revision: 1,
                    last_blob_sha256_hex: h3.clone(),
                    last_commitment_authority_seq: Some(2),
                    last_key_version: Some(1),
                },
            )
            .unwrap();
        ws_store.save_v2(&ws_id, &partial).unwrap();

        // Legacy `save()` preserves ALL resource pins.
        let v1_view = ws_store.load_optional(&ws_id).unwrap().unwrap();
        ws_store.save(&ws_id, &v1_view).unwrap();
        let reloaded = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
        assert_eq!(
            reloaded
                .security_pin
                .resource_commitment_pin("res_doc_a")
                .unwrap()
                .highest_revision,
            2
        );
        assert_eq!(
            reloaded
                .security_pin
                .resource_commitment_pin("res_doc_b")
                .unwrap()
                .highest_revision,
            1
        );
        assert_eq!(reloaded.security_pin.highest_manifest_revision(), Some(4));

        // 4. Revision regression rejected fail-closed (manifest -> MANIFEST_ROLLBACK_DETECTED, doc -> BLOB_ROLLBACK_DETECTED).
        let mut reg_man = reloaded.clone();
        reg_man
            .security_pin
            .resource_commitment_pins
            .get_mut(WORKSPACE_MANIFEST_RESOURCE_ID)
            .unwrap()
            .highest_revision = 3;
        let err = ws_store.save_v2(&ws_id, &reg_man).unwrap_err();
        assert!(err.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        let mut reg_doc = reloaded.clone();
        reg_doc
            .security_pin
            .resource_commitment_pins
            .get_mut("res_doc_a")
            .unwrap()
            .highest_revision = 1;
        let err = ws_store.save_v2(&ws_id, &reg_doc).unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 5. authority_seq regression & committed->uncommitted stripping rejected fail-closed.
        let mut reg_auth = reloaded.clone();
        reg_auth
            .security_pin
            .resource_commitment_pins
            .get_mut("res_doc_a")
            .unwrap()
            .last_commitment_authority_seq = Some(1);
        let err = ws_store.save_v2(&ws_id, &reg_auth).unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        let mut strip_auth = reloaded.clone();
        strip_auth
            .security_pin
            .resource_commitment_pins
            .get_mut("res_doc_a")
            .unwrap()
            .last_commitment_authority_seq = None;
        let err = ws_store.save_v2(&ws_id, &strip_auth).unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 6. Same-revision hash equivocation rejected fail-closed.
        let mut equiv = reloaded.clone();
        equiv
            .security_pin
            .resource_commitment_pins
            .get_mut("res_doc_a")
            .unwrap()
            .last_blob_sha256_hex = h3.clone();
        let err = ws_store.save_v2(&ws_id, &equiv).unwrap_err();
        assert!(err.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));

        // 7. Malformed hex / zero revision rejected on save_v2 and load_optional_v2.
        let mut bad_hex = reloaded.clone();
        bad_hex
            .security_pin
            .resource_commitment_pins
            .get_mut("res_doc_a")
            .unwrap()
            .last_blob_sha256_hex = "ZZ".repeat(32);
        assert!(matches!(
            ws_store.save_v2(&ws_id, &bad_hex),
            Err(CliError::Config(_))
        ));

        let mut bad_rev = reloaded;
        bad_rev
            .security_pin
            .resource_commitment_pins
            .get_mut("res_doc_a")
            .unwrap()
            .highest_revision = 0;
        assert!(matches!(
            ws_store.save_v2(&ws_id, &bad_rev),
            Err(CliError::Config(_))
        ));

        // 8. Finding 4b: last_key_version regression at strictly higher revision MUST fail closed
        //    even when `clamp_stale_revision == true` (clamping only applies when revision is equal).
        let existing_kv2 = ResourceCommitmentPinV2 {
            highest_revision: 2,
            last_blob_sha256_hex: h1.clone(),
            last_commitment_authority_seq: Some(2),
            last_key_version: Some(2),
        };
        let next_higher_rev_lower_kv = ResourceCommitmentPinV2 {
            highest_revision: 3,
            last_blob_sha256_hex: h2.clone(),
            last_commitment_authority_seq: Some(2),
            last_key_version: Some(1),
        };
        let err_doc_kv = merge_single_resource_commitment_pin(
            "res_doc_a",
            &existing_kv2,
            &next_higher_rev_lower_kv,
            true,
        )
        .unwrap_err();
        assert!(err_doc_kv.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));
        let err_man_kv = merge_single_resource_commitment_pin(
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &existing_kv2,
            &next_higher_rev_lower_kv,
            true,
        )
        .unwrap_err();
        assert!(err_man_kv.has_error_code(ERR_MANIFEST_ROLLBACK_DETECTED));

        // Equal revision with clamp_stale_revision=true clamps cleanly; false fails closed.
        let same_rev_lower_kv = ResourceCommitmentPinV2 {
            highest_revision: 2,
            last_blob_sha256_hex: h1,
            last_commitment_authority_seq: Some(2),
            last_key_version: Some(1),
        };
        let clamped = merge_single_resource_commitment_pin(
            "res_doc_a",
            &existing_kv2,
            &same_rev_lower_kv,
            true,
        )
        .unwrap();
        assert_eq!(clamped.last_key_version, Some(2));
        let err_strict = merge_single_resource_commitment_pin(
            "res_doc_a",
            &existing_kv2,
            &same_rev_lower_kv,
            false,
        )
        .unwrap_err();
        assert!(err_strict.has_error_code(ERR_BLOB_ROLLBACK_DETECTED));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn h4_concurrent_update_security_pin_serializes_with_lockfile_and_enforces_pin_cap() {
        let tmp = tempdir().unwrap();
        let session_store = SessionStore::new(tmp.path().join("cfg"));
        let ws_id = WorkspaceId::new("ws_33333333-3333-4333-8333-333333333333").unwrap();
        let now = Utc::now();

        // 1. Multi-thread concurrent `update_security_pin` calls across distinct resources
        //    AND racing stale vs newer revisions on the same resource MUST preserve every
        //    resource pin and converge monotonically without lost updates or spurious errors.
        let mut handles = Vec::new();
        for tid in 0..8usize {
            let store_clone = session_store.clone();
            let ws_clone = ws_id.clone();
            handles.push(std::thread::spawn(move || {
                let ws_store = WorkspaceStateStore::from_session_store(&store_clone);
                let tid_u8 = u8::try_from(tid).unwrap();
                for step in 1..=6u64 {
                    let step_u8 = u8::try_from(step).unwrap();
                    let sha = format!("{:02x}", tid_u8.wrapping_add(step_u8)).repeat(32);
                    let res = format!("res_thread_{tid}_{step}");
                    ws_store
                        .update_security_pin(&ws_clone, None, now, |sec| {
                            sec.record_resource_commitment_pin(
                                &res,
                                ResourceCommitmentPinV2 {
                                    highest_revision: step,
                                    last_blob_sha256_hex: sha.clone(),
                                    last_commitment_authority_seq: Some(step),
                                    last_key_version: Some(1),
                                },
                            )?;
                            // Also race on a shared resource where lower revisions clamp cleanly
                            // (matching `commitment.rs` / `verification_gate.rs` concurrent persist path).
                            let hot_pin = ResourceCommitmentPinV2 {
                                highest_revision: step,
                                last_blob_sha256_hex: "aa".repeat(32),
                                last_commitment_authority_seq: Some(step),
                                last_key_version: Some(1),
                            };
                            if let Some(existing) = sec.resource_commitment_pin("res_shared_hot") {
                                let merged = merge_single_resource_commitment_pin(
                                    "res_shared_hot",
                                    existing,
                                    &hot_pin,
                                    true,
                                )?;
                                sec.resource_commitment_pins
                                    .insert("res_shared_hot".to_owned(), merged);
                            } else {
                                sec.record_resource_commitment_pin("res_shared_hot", hot_pin)?;
                            }
                            Ok(())
                        })
                        .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let ws_store = WorkspaceStateStore::from_session_store(&session_store);
        let loaded = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
        assert_eq!(
            loaded
                .security_pin
                .resource_commitment_pin("res_shared_hot")
                .unwrap()
                .highest_revision,
            6
        );
        for tid in 0..8usize {
            for step in 1..=6u64 {
                let res = format!("res_thread_{tid}_{step}");
                assert!(
                    loaded.security_pin.resource_commitment_pin(&res).is_some(),
                    "concurrent writer lost pin for {res}"
                );
            }
        }

        // 2. Pin count cap (`MAX_RESOURCE_COMMITMENT_PINS`) & 4 MiB size cap MUST never evict
        //    `res_workspace_manifest` and MUST keep serialized JSON <= MAX_WORKSPACE_STATE_FILE_BYTES.
        ws_store
            .update_security_pin(&ws_id, Some("blob_manifest_pin"), now, |sec| {
                sec.record_resource_commitment_pin(
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    ResourceCommitmentPinV2 {
                        highest_revision: 10,
                        last_blob_sha256_hex: "ff".repeat(32),
                        last_commitment_authority_seq: Some(4),
                        last_key_version: Some(2),
                    },
                )?;
                for i in 0..(MAX_RESOURCE_COMMITMENT_PINS + 25) {
                    sec.resource_commitment_pins.insert(
                        format!("res_bulk_{i:05}"),
                        ResourceCommitmentPinV2 {
                            highest_revision: 1,
                            last_blob_sha256_hex: "11".repeat(32),
                            last_commitment_authority_seq: Some(1),
                            last_key_version: Some(1),
                        },
                    );
                }
                Ok(())
            })
            .unwrap();

        let capped = ws_store.load_optional_v2(&ws_id).unwrap().unwrap();
        assert!(
            capped.security_pin.resource_commitment_pins.len() <= MAX_RESOURCE_COMMITMENT_PINS,
            "pin map must be bounded to MAX_RESOURCE_COMMITMENT_PINS"
        );
        let man_pin = capped
            .security_pin
            .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
            .expect("manifest pin must never be evicted");
        assert_eq!(man_pin.highest_revision, 10);
        let raw_len = std::fs::metadata(ws_store.state_path(&ws_id))
            .unwrap()
            .len();
        assert!(
            raw_len <= MAX_WORKSPACE_STATE_FILE_BYTES as u64,
            "workspace state file must stay <= 4 MiB"
        );
    }
}
